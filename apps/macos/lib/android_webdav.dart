import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'agent_bridge.dart';
import 'sync_ciphertext.dart';
import 'app_presentation.dart';

/// Android 只负责 HTTPS 密文传输；合并、MAC 校验及提交仍由同一 Rust Core 完成。
class AndroidWebDav {
  static final instance = AndroidWebDav();
  static const _channel = MethodChannel('credpivot/agent');
  static const _testDirectoryRoot = '.credpivot-tests';
  static const _pendingDeleteDirectory = 'pending-delete';
  final _clients = <HttpClient>{};
  final _random = Random.secure();
  int _epoch = 0;
  String _cancellationKey = 'sync.errors.locked';
  bool _busy = false;
  bool _bootstrapRead = false;
  String? _verifiedLocation;
  ({String identity, bool writable})? _testedDraft;
  final _blockedWrites = <String>{};
  String? _cleanupLocation;
  DateTime _cleanupDue = DateTime.fromMillisecondsSinceEpoch(0);
  final _historyReferences = <String, _DavHistory>{};
  bool? _cleanupDeleteVerifiedForNutstore;
  final _pendingTestDirectories = <String, Set<String>>{};
  File? _probeJournal;
  final _retryAfter = <String, DateTime>{};

  String _nonce() {
    final bytes = List.generate(16, (_) => _random.nextInt(256));
    bytes[6] = (bytes[6] & 15) | 64; bytes[8] = (bytes[8] & 63) | 128;
    final hex = bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    // 随机测试目录只通过本机清理清单回收，不扫描或删除他人目录。
    return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}';
  }
  Never _fail(String key, {Map<String, dynamic>? details}) {
    final status = details?['http_status'];
    final message = tr(key);
    throw PlatformException(code: key, details: details, message: status is int
        ? tr('sync.errors.httpDetail', args: {'message': message, 'status': status}) : message);
  }
  Future<Map<String, dynamic>> _agent(Map<String, dynamic> request) async => AgentBridge.payloadOf(await AgentBridge.request(request));
  Future<String> _hash(List<int> data) async => (await _channel.invokeMethod<String>('androidSha256', Uint8List.fromList(data)))!;

  bool _isTestDirectoryPath(String path) {
    const container = '$_testDirectoryRoot/';
    if (!path.startsWith(container)) return false;
    final name = path.substring(container.length);
    return RegExp(r'^\.credpivot-test-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$').hasMatch(name);
  }

  Future<void> _loadProbeJournal() async {
    if (_probeJournal != null) return;
    try {
      final paths = await _channel.invokeMapMethod<String, dynamic>('androidPaths');
      final home = paths?['home'];
      if (home is! String || home.isEmpty) throw const FormatException();
      final file = File('$home/.credpivot/webdav-probes.json');
      final loaded = <String, Set<String>>{};
      final blockedWrites = <String>{};
      if (await file.exists()) {
        if (await file.length() > 512 * 1024) throw const FormatException();
        final data = jsonDecode(await file.readAsString());
        if (data is! Map || data['version'] != 1 || data['pending'] is! Map) throw const FormatException();
        final blocked = data['blocked_writes'] ?? const [];
        if (blocked is! List || blocked.any((value) => value is! String || !RegExp(r'^[0-9a-f]{64}$').hasMatch(value))) throw const FormatException();
        blockedWrites.addAll(blocked.cast<String>());
        for (final entry in (data['pending'] as Map).entries) {
          if (entry.key is! String || !RegExp(r'^[0-9a-f]{64}$').hasMatch(entry.key as String) || entry.value is! List) throw const FormatException();
          final names = <String>{};
          for (final name in entry.value as List) {
            if (name is! String || !_isTestDirectoryPath(name)) throw const FormatException();
            names.add(name);
          }
          if (names.isNotEmpty) loaded[entry.key as String] = names;
        }
      }
      _pendingTestDirectories.addAll(loaded);
      _blockedWrites.addAll(blockedWrites);
      _probeJournal = file;
    } catch (_) { _fail('sync.errors.probeJournal'); }
  }

  Future<bool> _probeJournalReadable() async {
    try {
      await _loadProbeJournal();
      return true;
    } on PlatformException catch (error) {
      if (error.code != 'sync.errors.probeJournal') rethrow;
      return false;
    }
  }

  Future<Map<String, dynamic>> _writePauseStatus(String? location, {bool nutstore = false}) async {
    final journalUnavailable = location != null && !await _probeJournalReadable();
    return {
      'writes_paused': journalUnavailable || (!nutstore && _blockedWrites.contains(location)),
      if (journalUnavailable) 'write_pause_reason': 'sync.errors.probeJournal',
    };
  }

  Future<void> _saveProbeJournal() async {
    try {
      final file = _probeJournal!;
      await file.parent.create(recursive: true);
      // 只存位置哈希、写入暂停状态与本机生成的随机目录名。
      final data = jsonEncode({'version': 1, 'blocked_writes': _blockedWrites.toList(), 'pending': {
        for (final entry in _pendingTestDirectories.entries)
          if (entry.value.isNotEmpty) entry.key: entry.value.toList(),
      }});
      if (utf8.encode(data).length > 512 * 1024) throw const FormatException();
      final temporary = File('${file.path}.tmp');
      await temporary.writeAsString(data, flush: true);
      await temporary.rename(file.path);
    } catch (_) { _fail('sync.errors.probeJournal'); }
  }

  void cancel({String reason = 'sync.errors.locked'}) {
    _epoch++;
    _cancellationKey = reason;
    _verifiedLocation = null;
    _testedDraft = null;
    _cleanupDeleteVerifiedForNutstore = null;
    for (final client in _clients.toList()) { client.close(force: true); }
  }

  Future<void> _check(int epoch, {Map<String, dynamic>? publishing, String? compatibilityLocation}) async {
    if (epoch != _epoch) _fail(_cancellationKey);
    if (compatibilityLocation != null) {
      final access = await _agent({'type': 'sync_compatibility_access'});
      if ((access['webdav'] as Map?)?['location'] != compatibilityLocation) _fail('sync.errors.configuration');
      if (epoch != _epoch) _fail(_cancellationKey);
      return;
    }
    final state = await _agent({'type': 'status'});
    if (_bootstrapRead) {
      if (state['vault_exists'] != false || state['unlocked'] == true) _fail('sync.bootstrap.existing');
    } else if (state['unlocked'] != true) { _fail('sync.errors.locked'); }
    if (publishing != null) await _agent({'type': 'sync_publish_authorize', ...publishing});
    if (epoch != _epoch) _fail(_cancellationKey);
  }

  Future<Map<String, dynamic>> _settings() async {
    final result = await _agent({'type': 'app_settings_get'});
    if ((result['warning'] ?? '') != '') _fail('sync.errors.settingsRead');
    return Map<String, dynamic>.from(result['settings'] as Map);
  }

  Future<String> _password(Map<String, dynamic> config) async {
    if (config['_password'] is String) return config['_password'] as String;
    final method = config['_compatibility_only'] == true ? 'androidSecureReadForSyncCheck' : 'androidSecureRead';
    final password = await _channel.invokeMethod<String>(method, config['location']);
    if (password == null || password.isEmpty) _fail('sync.errors.passwordMissing');
    return password;
  }

  Future<Map<String, dynamic>> _normalize(Map<String, dynamic> args) async {
    final input = (args['server_url'] ?? '').toString().trim();
    final uri = Uri.tryParse(input);
    if (uri == null || uri.scheme != 'https' || uri.host.isEmpty || uri.userInfo.isNotEmpty || uri.hasQuery || uri.hasFragment ||
        RegExp(r'[\x00-\x20\x7f\\]').hasMatch(input) || uri.pathSegments.any((s) => s == '.' || s == '..')) { _fail('sync.errors.address'); }
    final rawPort = args['port']?.toString() ?? '';
    final port = rawPort.isEmpty ? null : int.tryParse(rawPort);
    if (rawPort.isNotEmpty && (port == null || port < 1 || port > 65535)) _fail('sync.errors.port');
    if (port != null && uri.hasPort && uri.port != port) _fail('sync.errors.portConflict');
    var base = uri.replace(port: port ?? (uri.hasPort ? uri.port : null));
    if (!base.path.endsWith('/')) base = base.replace(path: '${base.path}/');
    final directory = (args['directory'] ?? '').toString();
    if (utf8.encode(directory).length > 2048 || RegExp(r'[\x00-\x1f\x7f\\]').hasMatch(directory) || directory.split('/').any((s) => s == '.' || s == '..')) _fail('sync.errors.directoryPath');
    final segments = directory.split('/').where((s) => s.isNotEmpty).toList();
    final baseSegments = base.pathSegments.toList();
    if (baseSegments.isNotEmpty && baseSegments.last.isEmpty) baseSegments.removeLast();
    final root = base.replace(pathSegments: [...baseSegments, ...segments, '']).toString();
    final username = (args['username'] ?? '').toString().trim();
    if (username.isEmpty || utf8.encode(username).length > 1024 || RegExp(r'[:\x00-\x1f\x7f]').hasMatch(username)) _fail('sync.errors.username');
    final interval = args['interval_seconds'];
    if (interval is! int || interval < 60 || interval > 3600) _fail('sync.errors.interval');
    final count = args['daily_history_count'] ?? 5;
    if (count is! int || count < 3 || count > 99) _fail('sync.errors.dailyHistoryCount');
    final provider = args['provider'] ?? 'custom';
    if (!['custom', 'nutstore', 'nextcloud', 'owncloud'].contains(provider)) _fail('sync.errors.configuration');
    if (root.length > 4096) _fail('sync.errors.address');
    return {'root': root, 'server_url': base.toString(), 'directory': segments.join('/'), 'username': username,
      'provider': provider, 'location': await _hash(utf8.encode(jsonEncode([root, username]).replaceAll('/', r'\/'))),
      'interval_seconds': interval, 'daily_history_count': count, 'automatic': args['automatic'] != false};
  }

  Future<Map<String, dynamic>> _scopePolicy(Map<String, dynamic> config) async {
    final draft = config['_sync_policy'];
    final raw = draft ?? (await _agent({'type': 'sync_policy_get', 'location': config['location']}))['policy'];
    if (raw is! Map) _fail('sync.policy.invalid');
    final policy = Map<String, dynamic>.from(raw);
    for (final kind in ['vault', 'browser', 'macos', 'android']) {
      final value = policy[kind];
      if (value is! Map || value['download'] is! bool || value['upload'] is! bool ||
          (value['upload'] == true && value['download'] != true)) _fail('sync.policy.invalid');
    }
    return policy;
  }
  Future<bool> _scopeAllowed(Map<String, dynamic> config, {required bool writing}) async {
    final scope = config['_sync_scope'] ?? 'vault';
    if (scope == 'template') return true;
    final policy = await _scopePolicy(config), direction = writing ? 'upload' : 'download';
    if (scope == 'connection') return !writing || policy.values.any((v) => (v as Map)[direction] == true);
    return (policy[scope] as Map?)?[direction] == true;
  }

  Future<String> _draftIdentity(Map<String, dynamic> draft, String password) async =>
      _hash(utf8.encode(jsonEncode(_sorted({
        'location': draft['location'], 'provider': draft['provider'], 'server_url': draft['server_url'],
        'policy': await _scopePolicy(draft), 'credential': await _hash(utf8.encode(password)),
      }))));

  String _agentFailureCode(AgentException error) {
    if (error.message.startsWith('sync.')) return error.message;
    if (error.code.startsWith('sync.')) return error.code;
    if (error.code == 'locked') return 'sync.errors.locked';
    return error.message.isNotEmpty ? error.message : error.code;
  }

  Future<_DavReply> _request(Map<String, dynamic> config, String path, int epoch,
      {String method = 'GET', List<int>? body, SyncCiphertext? bodyFile, SyncCiphertext? outputFile, bool digest = false,
      Map<String, String> headers = const {}, int limit = 64 * 1024 * 1024,
      Map<String, dynamic>? publishing, Uri? listingPage, bool lockCommit = false}) async {
    final location = config['location'] as String;
    final compatibilityLocation = config['_compatibility_only'] == true ? location : null;
    late final Uri root;
    late final Uri uri;
    late final String password;
    late final HttpClient client;
    final writing = !['GET', 'HEAD', 'PROPFIND'].contains(method);
    try {
      if ((_bootstrapRead || compatibilityLocation != null) && method != 'GET') _fail('sync.errors.operation');
      if (!await _scopeAllowed(config, writing: writing && config['_lock_release'] != true)) _fail('sync.policy.disabled');
      await _check(epoch, publishing: publishing, compatibilityLocation: compatibilityLocation);
      if (writing && config['_lock_protocol'] != true && config['_nutstore_locked_publish'] != true && !_ignoresWritePause(config)) {
        await _loadProbeJournal();
        if (_blockedWrites.contains(location) && config['_manual_probe'] != true) _fail('sync.errors.probeMatchConcurrent');
      }
      final retry = _retryAfter[location];
      if (retry != null && DateTime.now().isBefore(retry)) {
        throw PlatformException(code: 'sync.errors.rateLimited', message: tr('sync.errors.rateLimited'),
          details: {'retry_after': retry.difference(DateTime.now()).inSeconds + 1});
      }
      root = Uri.parse(config['root'] as String);
      uri = Uri.parse(config['root'] as String).resolve(path);
      if (path.startsWith('/') || path.contains(':') || path.contains('\\') || path.split('/').any((s) => s == '.' || s == '..') ||
          uri.origin != root.origin || !uri.path.startsWith(root.path) || uri.hasQuery || uri.hasFragment) { _fail('sync.errors.requestPath'); }
      if (listingPage != null && (method != 'PROPFIND' || headers['Depth'] != '1' ||
          listingPage.origin != uri.origin || listingPage.path != uri.path || listingPage.userInfo.isNotEmpty ||
          listingPage.hasFragment || listingPage.toString().length > 8192)) _fail('sync.cleanup.incomplete');
      password = await _password(config);
      if (lockCommit && epoch != _epoch) _fail(_cancellationKey);
      client = HttpClient()..connectionTimeout = const Duration(seconds: 30);
    } on PlatformException catch (error) {
      if (lockCommit) throw _HeadNotSent(error.code);
      rethrow;
    } on AgentException catch (error) {
      if (lockCommit) throw _HeadNotSent(_agentFailureCode(error));
      rethrow;
    } catch (_) {
      if (lockCommit) throw _HeadNotSent('sync.errors.operation');
      rethrow;
    }
    _clients.add(client);
    try {
      final reply = await (() async {
        final request = await client.openUrl(method, listingPage ?? uri);
        if (lockCommit && epoch != _epoch) throw _HeadNotSent(_cancellationKey);
        request.followRedirects = false;
        request.headers.set('Authorization', 'Basic ${base64Encode(utf8.encode('${config['username']}:$password'))}');
        request.headers.set('User-Agent', 'CredPivot/1');
        request.headers.set('Content-Type', 'application/octet-stream');
        headers.forEach(request.headers.set);
        if (bodyFile != null) {
          if (body != null || bodyFile.bytes == null) _fail('sync.errors.format');
          request.contentLength = bodyFile.bytes!;
          await request.addStream(bodyFile.openRead());
        } else if (body != null) { request.contentLength = body.length; request.add(body); }
        final response = await request.close();
        final ceiling = (outputFile != null || digest) && response.statusCode != 200 ? min(limit, 64 * 1024) : limit;
        if (response.contentLength > ceiling) _fail('sync.errors.responseTooLarge');
        if ((outputFile != null || digest) && response.statusCode == 200) {
          final copied = await SyncCiphertext.consume(response, outputFile: outputFile, limit: ceiling);
          return _DavReply(response.statusCode, Uint8List(0), response.headers, digest: copied.sha256, bytes: copied.bytes);
        }
        final buffer = BytesBuilder(copy: false);
        await for (final chunk in response) {
          if (buffer.length + chunk.length > ceiling) _fail('sync.errors.responseTooLarge');
          buffer.add(chunk);
        }
        return _DavReply(response.statusCode, buffer.takeBytes(), response.headers);
      })().timeout(const Duration(seconds: 45));
      await _check(epoch, publishing: publishing, compatibilityLocation: compatibilityLocation);
      if (reply.status == 401) _fail('sync.errors.unauthorized', details: {'http_status': reply.status});
      if (reply.status == 403) _fail('sync.errors.forbidden', details: {'http_status': reply.status});
      if (reply.status == 429) {
        final delay = (int.tryParse(reply.headers.value('retry-after') ?? '') ?? 120).clamp(60, 86400).toInt();
        _retryAfter[location] = DateTime.now().add(Duration(seconds: delay));
        throw PlatformException(code: 'sync.errors.rateLimited', message: tr('sync.errors.rateLimited'), details: {'retry_after': delay, 'http_status': reply.status});
      }
      if (writing && reply.status == 507) _fail('sync.storage.providerFull', details: {'http_status': reply.status});
      if (reply.status >= 500 && !(method == 'PROPFIND' && headers['Depth'] == '0' && reply.status == 501)) {
        _fail('sync.errors.server', details: {'http_status': reply.status});
      }
      if (reply.status >= 300 && reply.status < 400 && reply.status != 304) _fail('sync.errors.redirect', details: {'http_status': reply.status});
      return reply;
    } on PlatformException { rethrow; }
    on AgentException { rethrow; }
    on TimeoutException { if (epoch != _epoch) _fail(_cancellationKey); _fail('sync.errors.timeout'); }
    on HandshakeException { if (epoch != _epoch) _fail(_cancellationKey); _fail('sync.errors.tls'); }
    on IOException { if (epoch != _epoch) _fail(_cancellationKey); _fail('sync.errors.network'); }
    finally { _clients.remove(client); client.close(force: true); }
  }

  String _tag(_DavReply reply) => _validatedTag(reply.headers.value('etag') ?? '');

  String _validatedTag(String tag) {
    if (tag.isEmpty) _fail('sync.errors.etagMissing');
    if (tag.toUpperCase().startsWith('W/')) _fail('sync.errors.etagWeak');
    final opaque = tag.startsWith('"') && tag.endsWith('"') ? tag.substring(1, tag.length - 1) : tag;
    if (tag.length > 1024 || opaque.isEmpty || opaque.codeUnits.any((c) => c != 33 && (c < 35 || c > 126))) _fail('sync.errors.etagFormat');
    return tag;
  }

  bool _sameDirectory(Uri expected, String href) {
    if (href.trim().isEmpty) return false;
    try {
      final observed = expected.resolve(href.trim());
      if (observed.scheme.toLowerCase() != expected.scheme.toLowerCase() ||
          observed.host.toLowerCase() != expected.host.toLowerCase() || observed.port != expected.port ||
          observed.userInfo.isNotEmpty || observed.hasQuery || observed.hasFragment) return false;
      // 目录末尾斜杠可省略；按解码后的独立路径段比较，不把编码后的斜杠当成目录分隔符。
      final actual = observed.pathSegments.toList(), target = expected.pathSegments.toList();
      if (actual.isNotEmpty && actual.last.isEmpty) actual.removeLast();
      if (target.isNotEmpty && target.last.isEmpty) target.removeLast();
      return actual.length == target.length && List.generate(target.length, (i) => actual[i] == target[i]).every((v) => v);
    } on FormatException { return false; }
  }

  Future<void> _directory(Map<String, dynamic> config, String path, int epoch,
      {bool create = true, bool allowMissing = false, String directory = 'target'}) async {
    var phase = 'read', reason = 'transport';
    int? status;
    Future<_DavReply> read() => _request(config, path, epoch, method: 'PROPFIND',
        body: utf8.encode('<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>'),
        headers: {'Depth': '0', 'Content-Type': 'application/xml'}, limit: 256 * 1024);
    try {
      var reply = await read();
      status = reply.status;
      if (status == 404 && allowMissing) return;
      if (status == 404 && create) {
        phase = 'create'; status = null;
        reply = await _request(config, path, epoch, method: 'MKCOL', limit: 1024);
        status = reply.status;
        // 与 Mac 一致，201 已确认创建成功，避免立即读回时的服务端可见性延迟。
        if (status == 201) return;
        // 已有目录或另一台设备刚创建目录时，可返回 405/409；重新读取确认，不能直接放行。
        if (![405, 409].contains(status)) { reason = 'http'; _fail('sync.errors.directory'); }
        phase = 'read'; status = null;
        reply = await read();
        status = reply.status;
      }
      if (status != 207) { reason = 'http'; _fail('sync.errors.directory'); }
      phase = 'parse'; reason = 'parse';
      final rows = await _channel.invokeListMethod<dynamic>('androidDavParse', reply.body) ?? [];
      final expected = Uri.parse(config['root'] as String).resolve(path);
      phase = 'verify'; reason = 'mismatch';
      if (!rows.any((r) => r is Map && r['collection'] == true && r['href'] is String && _sameDirectory(expected, r['href'] as String))) {
        _fail('sync.errors.directoryMismatch');
      }
    } on PlatformException catch (error) {
      if (error.code == 'sync.test.cancelled' || error.code == 'sync.errors.locked') rethrow;
      final details = error.details is Map ? Map<String, dynamic>.from(error.details as Map) : <String, dynamic>{};
      final httpStatus = details['http_status'] ?? status;
      if (details['http_status'] is int && (phase == 'read' || phase == 'create')) reason = 'http';
      throw PlatformException(code: error.code, message: tr('sync.errors.directoryContext', args: {
        'message': error.message ?? tr('sync.errors.directory'),
        'directory': tr('sync.directory.$directory'),
        'phase': tr('sync.directory.phase.$phase'),
        'status': httpStatus == null ? '' : ' · HTTP $httpStatus',
      }), details: {...details, 'directory': directory, 'directory_phase': phase, 'directory_reason': reason,
        if (httpStatus != null) 'http_status': httpStatus});
    }
  }

  Future<void> _logFailure(String method, Object error) async {
    final code = error is PlatformException ? error.code : error is AgentException ? error.code : '';
    if (['sync.test.cancelled', 'sync.errors.locked', 'locked'].contains(code)) return;
    final raw = error is PlatformException ? error.details : error is AgentException ? error.details : null;
    final details = raw is Map ? raw : const {};
    final status = details['http_status'];
    try {
      // 日志只交付固定枚举和 HTTP 状态，不传 URL、目录原文、账号、密码或异常全文。
      await _channel.invokeMethod<void>('androidWebDavError', {
        'operation': const {'webdavTest': 1, 'webdavSave': 2, 'webdavRead': 3, 'webdavPublish': 4,
          'webdavProbe': 5, 'webdavCleanup': 6, 'webdavBootstrapRead': 7, 'webdavSettings': 8, 'webdavRemove': 9, 'webdavStorage': 10}[method] ?? 0,
        'phase': const {'read': 1, 'create': 2, 'parse': 3, 'verify': 4, 'cleanup': 5}[details['directory_phase']] ?? 0,
        'directory': const {'endpoint': 1, 'target': 2, 'snapshots': 3, 'backups': 4, 'test': 5}[details['directory']] ?? 0,
        'status': status is int && status >= 100 && status <= 599 ? status : 0,
        'reason': const {'http': 1, 'parse': 2, 'mismatch': 3, 'transport': 4}[details['directory_reason']] ?? 0,
      }).timeout(const Duration(seconds: 2));
    } catch (_) { /* 日志失败不能覆盖原始同步错误。 */ }
  }

  Future<_DavReply> _move(Map<String, dynamic> config, String source, String target, int epoch, {Map<String, dynamic>? publishing}) =>
      _request(config, source, epoch, method: 'MOVE', headers: {'Destination': Uri.parse(config['root'] as String).resolve(target).toString(), 'Overwrite': 'F'}, limit: 1024,
        publishing: publishing);
  bool _rejects(Map<String, dynamic> config, int status) => status == 412 || (config['provider'] == 'nutstore' && status == 409);
  static final _revisionPattern = RegExp(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$');
  String _publishStage(String revision) => '.credpivot-publish-$revision.json';
  bool _isPublishStage(String path) => path.startsWith('.credpivot-publish-') && path.endsWith('.json') &&
      _revisionPattern.hasMatch(path.substring('.credpivot-publish-'.length, path.length - '.json'.length));
  bool _same(List<int> a, List<int> b) => a.length == b.length && List.generate(a.length, (i) => a[i] == b[i]).every((v) => v);

  Future<bool> _cleanupTestDirectory(Map<String, dynamic> config, String name, int epoch) async {
    if (!_isTestDirectoryPath(name)) return false;
    final scratch = {...config, 'root': Uri.parse(config['root'] as String).resolve('$name/').toString()};
    final root = Uri.parse(scratch['root'] as String);
    Future<List<dynamic>?> listing(String path) async {
      final reply = await _request(scratch, path, epoch, method: 'PROPFIND',
        headers: {'Depth': '1', 'Content-Type': 'application/xml'},
        body: utf8.encode('<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>'), limit: 256 * 1024);
      if (reply.status == 404) return null;
      if (reply.status != 207 || (reply.headers.value('link') ?? '').toLowerCase().contains('next')) _fail('sync.errors.probeCleanup');
      return await _channel.invokeListMethod<dynamic>('androidDavParse', reply.body) ?? [];
    }
    final rows = await listing('');
    if (rows == null) return true;
    const files = {'probe', 'move-a', 'move-b', 'move-target-a', 'move-target-b'};
    final observed = <String>{};
    var foundRoot = false;
    for (final row in rows) {
      if (row is! Map || row['href'] is! String) return false;
      if (_sameDirectory(root, row['href'] as String)) {
        if (row['collection'] != true || foundRoot) return false;
        foundRoot = true; continue;
      }
      final matches = files.where((file) => _sameDirectory(root.resolve(file), row['href'] as String));
      if (matches.length != 1 || row['collection'] == true || !observed.add(matches.single)) return false;
    }
    if (!foundRoot) return false;
    for (final file in observed) {
      final deleted = await _request(scratch, file, epoch, method: 'DELETE', limit: 1024);
      if (![200, 204, 404].contains(deleted.status)) return false;
    }
    // DELETE 集合会递归删除；必须再次确认本次随机目录已空，未知内容一律保留。
    final remaining = await listing('');
    if (remaining == null) return true;
    if (remaining.length != 1 || remaining.single is! Map || remaining.single['collection'] != true ||
        remaining.single['href'] is! String || !_sameDirectory(root, remaining.single['href'] as String)) return false;
    final deleted = await _request(scratch, '', epoch, method: 'DELETE', limit: 1024);
    return [200, 204, 404].contains(deleted.status) && await listing('') == null;
  }

  Future<void> _ensureTargetDirectory(Map<String, dynamic> config, int epoch) async {
    final base = {...config, 'root': config['server_url']};
    await _directory(base, '', epoch, create: false, directory: 'endpoint');
    var prefix = '';
    for (final part in (config['directory'] as String).split('/').where((s) => s.isNotEmpty)) {
      prefix += '${Uri.encodeComponent(part)}/'; await _directory(base, prefix, epoch);
    }
  }

  Future<void> _probe(Map<String, dynamic> configuration, int epoch, List<Map<String, dynamic>> checks, {bool cache = true}) async {
    var config = configuration;
    final location = config['location'] as String;
    await _loadProbeJournal();
    if (!_ignoresWritePause(config) && _blockedWrites.contains(location) && config['_manual_probe'] != true) _fail('sync.errors.probeMatchConcurrent');
    void passed(String key, [List<int> statuses = const []]) => checks.add({'key': key, 'passed': true, 'statuses': statuses});
    await _ensureTargetDirectory(config, epoch);
    passed('directory');
    final pending = _pendingTestDirectories.putIfAbsent(config['location'] as String, () => <String>{});
    for (final name in pending.toList().take(8)) {
      try { if (await _cleanupTestDirectory(configuration, name, epoch)) pending.remove(name); } catch (_) { break; }
    }
    await _saveProbeJournal();
    if (pending.length >= 32) _fail('sync.errors.probeCleanup');
    await _directory(config, '$_testDirectoryRoot/', epoch, directory: 'test');
    final testDirectory = '$_testDirectoryRoot/.credpivot-test-${_nonce()}';
    final existing = await _request(config, '$testDirectory/', epoch, method: 'PROPFIND', headers: {'Depth': '0'}, limit: 256 * 1024);
    if (existing.status != 404) _fail('sync.errors.probeDirectory',
      details: {'directory': 'test', 'directory_phase': 'read', 'http_status': existing.status});
    // 先落盘再创建：即使 MKCOL 已成功但进程来不及收到响应，也能下次清理。
    pending.add(testDirectory);
    await _saveProbeJournal();
    final made = await _request(config, '$testDirectory/', epoch, method: 'MKCOL', limit: 1024);
    if (made.status != 201) _fail('sync.errors.probeDirectory',
      details: {'directory': 'test', 'directory_phase': 'create', 'http_status': made.status});
    config = {...config, 'root': Uri.parse(config['root'] as String).resolve('$testDirectory/').toString()};
    const paths = ['probe', 'move-a', 'move-b', 'move-target-a', 'move-target-b'];
    final first = utf8.encode('credpivot-one-${_nonce()}'), second = utf8.encode('credpivot-two-${_nonce()}');
    var succeeded = false;
    var unsafeWrites = false;
    try {
      await _directory(config, '', epoch, create: false, directory: 'test');
      passed('testDirectory');
      final created = await _request(config, paths[0], epoch, method: 'PUT', body: first, limit: 1024);
      final old = await _request(config, paths[0], epoch, limit: 1024);
      if (![200, 201, 204].contains(created.status) || old.status != 200 || !_same(old.body, first)) _fail('sync.errors.probeReadback');
      passed('readWrite', [created.status, old.status]);
      final tag = _tag(old);
      final invalid = _nonce();
      final wrong = await _request(config, paths[0], epoch, method: 'PUT', body: second,
        headers: {'If-Match': tag.startsWith('"') ? '"$invalid"' : invalid}, limit: 1024);
      final unchanged = await _request(config, paths[0], epoch, limit: 1024);
      if (wrong.status != 412 || !_same(unchanged.body, first) || _tag(unchanged) != tag) _fail('sync.errors.probeMatchWrong');
      passed('matchWrong', [wrong.status]);
      final updated = await _request(config, paths[0], epoch, method: 'PUT', body: second, headers: {'If-Match': tag}, limit: 1024);
      final visible = await _request(config, paths[0], epoch, limit: 1024);
      if (![200, 201, 204].contains(updated.status) || !_same(visible.body, second) || _tag(visible) == tag) _fail('sync.errors.probeMatchUpdate');
      passed('matchUpdate', [updated.status]);
      final stale = await _request(config, paths[0], epoch, method: 'PUT', body: first, headers: {'If-Match': tag}, limit: 1024);
      final retained = await _request(config, paths[0], epoch, limit: 1024);
      if (stale.status != 412 || !_same(retained.body, second)) _fail('sync.errors.probeMatchStale');
      passed('matchStale', [stale.status]);
      final current = _tag(retained);
      final concurrentBody = utf8.encode(_nonce());
      final updates = await Future.wait([
        _request(config, paths[0], epoch, method: 'PUT', body: first, headers: {'If-Match': current}, limit: 1024),
        _request(config, paths[0], epoch, method: 'PUT', body: concurrentBody, headers: {'If-Match': current}, limit: 1024),
      ]);
      final statuses = updates.map((r) => r.status).toList();
      unsafeWrites = statuses.where((status) => [200, 201, 204].contains(status)).length != 1 ||
          statuses.where((status) => status == 412).length != 1;
      final updatedVisible = await _request(config, paths[0], epoch, limit: 1024);
      unsafeWrites = unsafeWrites || updatedVisible.status != 200 ||
          !_same(updatedVisible.body, statuses[0] == 412 ? concurrentBody : first);
      if (unsafeWrites) {
        checks.add({'key': 'matchConcurrent', 'passed': false, 'failed': true, 'statuses': statuses});
        _fail('sync.errors.probeMatchConcurrent', details: {'http_statuses': statuses});
      }
      passed('matchConcurrent', statuses);
      await _unique(config, paths[1], first, epoch);
      await _unique(config, paths[2], second, epoch);
      final moved = await _move(config, paths[1], paths[3], epoch);
      final movedBody = await _request(config, paths[3], epoch, limit: 1024);
      final gone = await _request(config, paths[1], epoch, limit: 1024);
      if (moved.status != 201 || movedBody.status != 200 || !_same(movedBody.body, first) || gone.status != 404) _fail('sync.errors.probeInitialMoveCreate');
      passed('initialMoveCreate', [moved.status]);
      final denied = await _move(config, paths[2], paths[3], epoch);
      final destination = await _request(config, paths[3], epoch, limit: 1024);
      final source = await _request(config, paths[2], epoch, limit: 1024);
      if (!_rejects(config, denied.status) || destination.status != 200 || source.status != 200 || !_same(destination.body, first) || !_same(source.body, second)) _fail('sync.errors.probeInitialMove');
      passed('initialMove', [denied.status]);
      await _unique(config, paths[1], first, epoch);
      final moves = await Future.wait([_move(config, paths[1], paths[4], epoch), _move(config, paths[2], paths[4], epoch)]);
      final winner = moves[0].status == 201 ? 0 : 1;
      final finalBody = await _request(config, paths[4], epoch, limit: 1024);
      final lost = await _request(config, paths[winner == 0 ? 2 : 1], epoch, limit: 1024);
      final won = await _request(config, paths[winner == 0 ? 1 : 2], epoch, limit: 1024);
      if (moves.where((r) => r.status == 201).length != 1 || !_rejects(config, moves[1 - winner].status) ||
          finalBody.status != 200 || lost.status != 200 || !_same(finalBody.body, winner == 0 ? first : second) || !_same(lost.body, winner == 0 ? second : first) || won.status != 404) { _fail('sync.errors.probeInitialMove'); }
      passed('initialMoveConcurrent', moves.map((r) => r.status).toList());
      succeeded = true;
    } finally {
      var cleaned = false;
      if (epoch == _epoch) {
        try { cleaned = await _cleanupTestDirectory(configuration, testDirectory, epoch); } catch (_) {}
      }
      if (cleaned) pending.remove(testDirectory);
      if (unsafeWrites && !_ignoresWritePause(configuration)) {
        _blockedWrites.add(location);
        if (_verifiedLocation == location) _verifiedLocation = null;
        _testedDraft = null;
      }
      if (cleaned || unsafeWrites) await _saveProbeJournal();
      if (succeeded) {
        if (epoch != _epoch) _fail(_cancellationKey);
        if (!cleaned) _fail('sync.errors.probeCleanup', details: {'directory': 'test', 'directory_phase': 'cleanup'});
        if (cache) { _verifiedLocation = location; _cleanupDeleteVerifiedForNutstore = null; }
        passed('cleanup');
      }
    }
  }

  String _snapshot(Map<String, dynamic> head) {
    final path = head['snapshot'], version = head['version'];
    if (head['format'] == 'credpivot-sync' && version is int && version > 4) _fail('sync.errors.clientUpgrade');
    if (head['format'] != 'credpivot-sync' || ![1, 2, 3, 4].contains(version) || path is! String || path.length > 180 ||
        !RegExp(r'^snapshots/credpivot_[A-Za-z0-9_-]+\.ovb$').hasMatch(path)) { _fail('sync.errors.format'); }
    return path;
  }

  Map<String, dynamic> _json(_DavReply reply) {
    try { return Map<String, dynamic>.from(jsonDecode(utf8.decode(reply.body)) as Map); }
    catch (_) { _fail('sync.errors.format'); }
  }

  Future<void> _unique(Map<String, dynamic> config, String path, List<int>? bytes, int epoch,
      {Map<String, dynamic>? publishing, SyncCiphertext? file}) async {
    bool matches(_DavReply reply) => file != null
        ? reply.digest == file.sha256Hex && reply.bytes == file.bytes : bytes != null && _same(reply.body, bytes);
    final exists = await _request(config, path, epoch, publishing: publishing, digest: file != null);
    if (exists.status == 200) { if (!matches(exists)) _fail('sync.errors.integrity'); return; }
    if (exists.status != 404) _fail('sync.errors.upload');
    final reply = await _request(config, path, epoch, method: 'PUT', body: bytes, bodyFile: file, publishing: publishing, limit: 1024);
    if (![200, 201, 204].contains(reply.status)) _fail('sync.errors.upload');
    final actual = await _request(config, path, epoch, publishing: publishing, digest: file != null);
    if (actual.status != 200 || !matches(actual)) _fail('sync.errors.integrity');
  }

  String _commitToken(_DavCommit commit) => '${commit.sequence?.toString() ?? 'legacy'}:${_tag(commit.reply)}';

  Future<_DavCommit?> _currentCommit(Map<String, dynamic> config, int epoch,
      {Map<String, dynamic>? publishing}) async {
    final reply = await _request(config, 'head.json', epoch, publishing: publishing, limit: 64 * 1024);
    if (reply.status == 404) return null;
    if (reply.status != 200) _fail('sync.errors.readRemoteHead', details: {'http_status': reply.status});
    final head = _json(reply), lineage = head['lineage'];
    _snapshot(head);
    final sequence = lineage is Map ? lineage['sequence'] : null;
    if ((head.containsKey('lineage') && (sequence is! int || sequence < 1 || sequence > 9007199254740991)) ||
        head['revision'] is! String) {
      _fail('sync.errors.format');
    }
    return _DavCommit(sequence as int?, head, reply);
  }

  Future<Map<String, dynamic>> _read(Map<String, dynamic> config, Map<String, dynamic> args, int epoch) async {
    final readOnly = _usesNutstoreCleanup(config) || config['_compatibility_only'] == true || _bootstrapRead || !await _probeJournalReadable() ||
        _blockedWrites.contains(config['location']) ||
        !await _scopeAllowed(config, writing: true);
    for (var attempt = 0; attempt < 3; attempt++) {
      final current = await _currentCommit(config, epoch);
      if (current == null) {
        if (!_bootstrapRead && config['_compatibility_only'] != true) {
          await _verifyEmptyVaultDirectory(config, epoch);
        }
        return {'empty': true, 'location': config['location']};
      }
      final head = current.head;
      String? tag;
      if (readOnly) { try { tag = _commitToken(current); } on PlatformException { tag = null; } }
      else { tag = _commitToken(current); }
      if (args['head_only'] == true) return {'head_only':true, 'head':head, 'location':config['location'], if (tag != null) 'etag':tag};
      if (attempt == 0 && tag != null && args['etag'] == tag) {
        return {'not_modified': true, 'location': config['location']};
      }
      final file = await SyncCiphertext.create(empty: _bootstrapRead);
      var handedOff = false;
      try {
        final snapshot = await _request(config, _snapshot(head), epoch, outputFile: file);
        if (snapshot.status == 404 && attempt < 2) continue;
        if (snapshot.status != 200 || snapshot.digest != head['sha256']) _fail('sync.errors.integrity');
        final modified = current.reply.headers.value('last-modified');
        handedOff = true;
        return {'head': head, if (tag != null) 'etag': tag, 'remote_file': file.ticket,
          'remote_bytes': snapshot.bytes, 'location': config['location'],
          if (_bootstrapRead && modified != null) 'modified': modified};
      } finally {
        if (!handedOff) await file.dispose();
      }
    }
    _fail('sync.errors.remoteChanged');
  }

  Future<void> _verifyEmptyVaultDirectory(Map<String, dynamic> config, int epoch) async {
    final entries = await _storageDirectory(config, '', epoch, allowMissing: true);
    if (entries.containsKey('head.json')) _fail('sync.errors.remoteChanged');
    // 两台设备都可能在发布入口前中断。只容许可辨认的暂存文件，入口仍由排他创建决定。
    if (entries['snapshots']?['collection'] == true) {
      final files = await _storageDirectory(config, 'snapshots/', epoch, allowMissing: true);
      if (files.entries.any((entry) => entry.value['collection'] == true ||
          !RegExp(r'^credpivot_(\d+|\d{8}T\d{6}Z)_[0-9a-fA-F-]{36}\.ovb$').hasMatch(entry.key))) {
        _fail('sync.errors.vaultDirectoryNotEmpty');
      }
    }
    final nutstore = _usesNutstoreCleanup(config);
    if (entries.entries.any((entry) => entry.value['collection'] == true
        ? !{'settings', _testDirectoryRoot, 'snapshots', 'locks'}.contains(entry.key)
        : !(RegExp(r'^\.credpivot-probe-[0-9a-fA-F-]{36}$').hasMatch(entry.key) ||
            (nutstore && _isPublishStage(entry.key))))) {
      _fail('sync.errors.vaultDirectoryNotEmpty');
    }
  }

  bool _lockFile(String path) {
    if (path == 'locks/publish.lock') return true;
    final match = RegExp(r'^locks/(candidate|released)-([0-9a-fA-F-]{36})\.json$').firstMatch(path);
    final id = match?.group(2);
    return id != null && RegExp(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$').hasMatch(id);
  }

  Future<Map<String, dynamic>> _lockHttp(Map<String, dynamic> config, Map<String, dynamic> args, int epoch) async {
    if (!_usesNutstoreCleanup(config) || args['location'] != config['location']) _fail('sync.errors.configuration');
    final method = args['method']?.toString() ?? '';
    final path = args['path']?.toString() ?? '';
    final destination = args['destination']?.toString() ?? '';
    final candidate = path.startsWith('locks/candidate-') && _lockFile(path);
    final release = method == 'MOVE' && path == 'locks/publish.lock' &&
        destination.startsWith('locks/released-') && _lockFile(destination);
    final allowed = method == 'MKCOL' && path == 'locks/' ||
        method == 'GET' && _lockFile(path) || method == 'PUT' && candidate ||
        method == 'MOVE' && candidate && destination == 'locks/publish.lock' || release;
    if (!allowed) _fail('sync.errors.requestPath');
    Uint8List? body;
    if (method == 'PUT') {
      final encoded = args['body_base64'];
      if (encoded is! String) _fail('sync.errors.operation');
      body = base64Decode(encoded);
      if (body.length > 4096) _fail('sync.errors.operation');
    }
    final headers = <String, String>{
      if (method == 'PUT') 'Content-Type': 'application/json',
      if (method == 'MOVE') ...{
        'Overwrite': 'F',
        'Destination': Uri.parse(config['root'] as String).resolve(destination).toString(),
      },
    };
    final reply = await _request({...config, '_lock_protocol': true,
        if (method == 'GET' || release) '_sync_scope': 'connection', if (release) '_lock_release': true}, path, epoch,
        method: method, body: body, headers: headers, limit: 4096);
    return {'status': reply.status, 'body_base64': base64Encode(reply.body)};
  }

  Future<void> _verifyPublishLock(Map<String, dynamic> config, Object? lockId, int epoch) async {
    final id = lockId?.toString() ?? '';
    if (!RegExp(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$').hasMatch(id)) {
      _fail('sync.errors.operation');
    }
    final lock = await _request(config, 'locks/publish.lock', epoch, limit: 4096);
    if (lock.status != 200) _fail('sync.errors.operation');
    final object = jsonDecode(utf8.decode(lock.body));
    if (object is! Map || object['version'] != 1 || object['resource'] != 'vault-publish' || object['lock_id'] != id) {
      _fail('sync.errors.operation');
    }
    final released = await _request(config, 'locks/released-$id.json', epoch, limit: 4096);
    if (released.status != 404) _fail('sync.errors.operation');
  }

  Map<String, dynamic> _headNotAttempted(String code) =>
      {'published': false, 'head_not_attempted': true, 'error': code};

  Future<Map<String, dynamic>> _commitLockedHead(Map<String, dynamic> config, Map<String, dynamic> args, int epoch) async {
    if (!_usesNutstoreCleanup(config)) return _headNotAttempted('sync.errors.operation');
    final head = args['head'];
    if (args['location'] != config['location'] || head is! Map<String, dynamic>) return _headNotAttempted('sync.errors.integrity');
    final revision = head['revision'];
    if (revision is! String || !_revisionPattern.hasMatch(revision) || args['head_exists'] is! bool) {
      return _headNotAttempted('sync.errors.integrity');
    }
    final headExists = args['head_exists'] == true;
    final staged = args['staged_head'];
    final locked = {...config, '_nutstore_locked_publish': true};
    final publishing = {'location': config['location'], 'head': head};
    final List<int> bytes;
    String? destination;
    try {
      bytes = utf8.encode(jsonEncode(head));
      await _verifyPublishLock(config, args['lock_id'], epoch);
      await _check(epoch, publishing: publishing);
      if (!headExists) {
        if (staged is! String || (staged != _publishStage(revision) &&
            !(args['resume'] == true && staged == '.credpivot-probe-$revision'))) {
          return _headNotAttempted('sync.errors.integrity');
        }
        final source = await _request(locked, staged, epoch, publishing: publishing, limit: 64 * 1024);
        if (source.status == 404) return _headNotAttempted('sync.errors.remoteChanged');
        if (source.status != 200 || !_same(source.body, bytes)) return _headNotAttempted('sync.errors.integrity');
        destination = Uri.parse(config['root'] as String).resolve('head.json').toString();
      }
    } on PlatformException catch (error) {
      return _headNotAttempted(error.code);
    } on AgentException catch (error) {
      return _headNotAttempted(_agentFailureCode(error));
    } catch (_) {
      return _headNotAttempted('sync.errors.operation');
    }
    final _DavReply written;
    try {
      if (headExists) {
        written = await _request(locked, 'head.json', epoch, method: 'PUT', body: bytes,
            headers: {'Content-Type': 'application/json'}, publishing: publishing, limit: 64 * 1024, lockCommit: true);
      } else {
        written = await _request(locked, staged as String, epoch, method: 'MOVE',
            headers: {'Destination': destination!, 'Overwrite': 'F'}, publishing: publishing, limit: 1024, lockCommit: true);
      }
    } on _HeadNotSent catch (error) {
      return _headNotAttempted(error.code);
    }
    if (headExists) {
      if (![200, 201, 204].contains(written.status)) _fail('sync.errors.upload');
    } else if (written.status != 201 && written.status != 409 && written.status != 412) {
      _fail('sync.errors.upload');
    }
    final visible = await _currentCommit(locked, epoch, publishing: publishing);
    if (visible == null || !_same(visible.reply.body, bytes)) _fail('sync.errors.remoteChanged');
    String? tag;
    try { tag = _commitToken(visible); } on PlatformException { tag = null; }
    return {'published': true, if (tag != null) 'etag': tag};
  }

  Future<Map<String, dynamic>> _publish(Map<String, dynamic> config, Map<String, dynamic> args, int epoch) async {
    if (args['location'] != config['location']) _fail('sync.errors.configuration');
    final nutstore = _usesNutstoreCleanup(config);
    final commitCheck = args['commit_check'] == true;
    final deferHead = args['defer_head'] == true;
    final commitOnly = commitCheck || args['commit_head'] == true;
    final lockedPublish = nutstore && args['lock_id'] != null;
    if (nutstore && !lockedPublish) _fail('sync.lock.disabled');
    if (nutstore && !deferHead && !commitCheck) _fail('sync.errors.operation');
    if (!nutstore) {
      await _loadProbeJournal();
      if (_blockedWrites.contains(config['location'])) _fail('sync.errors.probeMatchConcurrent');
    }
    final head = Map<String, dynamic>.from(args['head'] as Map);
    if (lockedPublish) {
      await _verifyPublishLock(config, args['lock_id'], epoch);
      config = {...config, '_nutstore_locked_publish': true};
    }
    final publishing = {'location': config['location'], 'head': head};
    await _check(epoch, publishing: publishing);
    final resume = args['resume'] == true;
    final path = _snapshot(head);
    final revision = head['revision'] as String;
    final prior = await _currentCommit(config, epoch, publishing: publishing);
    final old = prior?.head;
    bool sameHead(Map? left, Map? right) => jsonEncode(_sorted(left)) == jsonEncode(_sorted(right));
    if (resume && prior != null && sameHead(old, head)) {
      final snapshot = await _request(config, path, epoch, publishing: publishing, digest: true);
      if (snapshot.status != 200 || snapshot.digest != head['sha256']) _fail('sync.errors.integrity');
      if (!lockedPublish) return {'published': true, 'etag': _commitToken(prior)};
      String? resumed;
      try { resumed = _commitToken(prior); } on PlatformException { resumed = null; }
      return {'published': true, if (resumed != null) 'etag': resumed};
    }
    String? tag = null;
    if (prior != null) {
      if (lockedPublish) {
        try { tag = _commitToken(prior); } on PlatformException { tag = null; }
      } else {
        tag = _commitToken(prior);
      }
    }
    final baseMatches = sameHead(old, args['expected_head'] as Map?) && old?['revision'] == head['parent'];
    if ((!resume && !lockedPublish && tag != args['etag']) || !baseMatches) {
      if (commitOnly) return {'published': false, 'head_not_attempted': true};
      if (resume) return {'published': false};
      _fail('sync.errors.remoteChanged');
    }
    Uint8List? archive;
    SyncCiphertext? archiveFile;
    if (commitOnly) {
      final stagedSnapshot = await _request(config, path, epoch, publishing: publishing, digest: true);
      if (stagedSnapshot.status != 200 || stagedSnapshot.digest != head['sha256']) {
        return {'published': false, 'head_not_attempted': true};
      }
    } else if (resume) {
      final staged = await _request(config, path, epoch, publishing: publishing, digest: true);
      if (staged.status == 404) return {'published': false};
      if (staged.status != 200 || staged.digest != head['sha256']) _fail('sync.errors.integrity');
      // 没有入口引用的快照超过七天后可被常规清理。只接续离回收窗口仍有余量的文件。
      DateTime modified, serverTime;
      try {
        modified = HttpDate.parse(staged.headers.value('last-modified') ?? '');
        serverTime = HttpDate.parse(staged.headers.value('date') ?? '');
      } catch (_) { return {'published': false}; }
      final now = serverTime.isBefore(DateTime.now()) ? serverTime : DateTime.now();
      if (modified.isBefore(now.subtract(const Duration(days: 6)))) return {'published': false};
    } else if (args['ovb_file'] != null) {
      archiveFile = await SyncCiphertext.inspect(args['ovb_file']);
      if (archiveFile.sha256Hex != head['sha256']) _fail('sync.errors.integrity');
    } else {
      final text = args['ovb'] as String;
      if (text.length > 90 * 1024 * 1024) _fail('sync.errors.format');
      archive = base64Decode(text);
      if (await _hash(archive) != head['sha256']) _fail('sync.errors.integrity');
    }
    final bytes = utf8.encode(jsonEncode(head));
    final legacyStage = '.credpivot-probe-$revision';
    var staged = lockedPublish ? _publishStage(revision) : legacyStage;
    if (lockedPublish && resume && prior == null) {
      // 升级前尚未发送 MOVE 的任务可以接续原暂存文件。
      final legacy = await _request(config, legacyStage, epoch, publishing: publishing, limit: 64 * 1024);
      if (legacy.status == 200 && _same(legacy.body, bytes)) { staged = legacyStage; }
      else if (legacy.status != 404) { _fail('sync.errors.integrity'); }
    }
    if (!commitOnly) {
      final lineage = head['lineage'];
      final expectedSequence = prior == null ? (resume && lineage == null ? null : 1)
          : prior.sequence == null ? null : prior.sequence! + 1;
      if (expectedSequence == null ? lineage != null : lineage is! Map || lineage['sequence'] != expectedSequence) {
        _fail('sync.errors.integrity');
      }
      final authorization = await _agent({'type': 'sync_publish_authorize', ...publishing});
      final important = prior != null && authorization['preserve_previous'] == true;
      var remaining = (archiveFile?.bytes ?? archive?.length ?? 0) + bytes.length;
      if (prior == null) {
        final stagedHead = await _request(config, staged, epoch, publishing: publishing, limit: 64 * 1024);
        if (stagedHead.status == 200 && _same(stagedHead.body, bytes)) {
          remaining -= bytes.length;
        } else if (stagedHead.status != 404) {
          _fail('sync.errors.integrity');
        }
        await _verifyEmptyVaultDirectory(config, epoch);
      }
      List<int>? historyBody;
      String? historyPath;
      if (prior != null) {
        final history = {'format': 'credpivot-history', 'version': 1, 'head': prior.head,
          'important': important, 'retired': false};
        try {
          final modified = prior.reply.headers.value('last-modified');
          if (modified != null) history['published_at_ms'] = HttpDate.parse(modified).millisecondsSinceEpoch;
        } catch (_) {}
        final stamp = path.split('_')[1];
        historyPath = 'backups/head_${stamp}_$revision.json';
        final existing = await _request(config, historyPath, epoch, publishing: publishing, limit: 64 * 1024);
        if (existing.status == 200) {
          final saved = _json(existing);
          if (saved['format'] != 'credpivot-history' || saved['version'] != 1 ||
              saved['retired'] is! bool || saved['important'] != important ||
              !sameHead(saved['head'] as Map?, prior.head)) _fail('sync.errors.integrity');
          if (saved['retired'] == true) {
            historyPath = 'backups/head_${stamp}_${_nonce()}.json';
            historyBody = utf8.encode(jsonEncode(history));
          }
        } else if (existing.status == 404) {
          historyBody = utf8.encode(jsonEncode(history));
        } else {
          _fail('sync.errors.upload');
        }
        remaining += historyBody?.length ?? 0;
      }
      await _checkStorage(config, epoch, args['storage_limit_bytes'], remaining);
      if (!nutstore && _verifiedLocation != config['location']) await _probe(config, epoch, []);
      await _directory(config, 'snapshots/', epoch);
      if (historyPath != null) await _directory(config, 'backups/', epoch);
      if (archive != null || archiveFile != null) await _unique(config, path, archive, epoch, publishing: publishing, file: archiveFile);
      if (historyBody != null) await _unique(config, historyPath!, historyBody, epoch, publishing: publishing);
    }
    if (deferHead) return {'prepared': true};
    if (commitCheck) {
      if (prior == null) await _unique(config, staged, bytes, epoch, publishing: publishing);
      final backup = old;
      return {
        'checked': true,
        'head_exists': prior != null,
        if (prior == null) 'staged_head': staged,
        if (backup != null) 'remote_backup_path': _snapshot(backup),
      };
    }
    if (prior == null) {
      await _unique(config, staged, bytes, epoch, publishing: publishing);
      final moved = await _move(config, staged, 'head.json', epoch, publishing: publishing);
      if (moved.status != 201 && !_rejects(config, moved.status)) _fail('sync.errors.upload');
    } else {
      final updated = await _request(config, 'head.json', epoch, method: 'PUT', body: bytes,
          headers: {'If-Match': _tag(prior.reply), 'Content-Type': 'application/json'}, publishing: publishing, limit: 64 * 1024);
      if (![200, 201, 204, 412].contains(updated.status)) _fail('sync.errors.upload');
    }
    final visible = await _currentCommit(config, epoch, publishing: publishing);
    if (visible == null || !_same(visible.reply.body, bytes)) _fail('sync.errors.remoteChanged');
    return {'published': true, 'etag': _commitToken(visible), if (old != null) 'remote_backup_path': _snapshot(old)};
  }

  dynamic _sorted(dynamic value) {
    if (value is Map) { final keys = value.keys.cast<String>().toList()..sort(); return {for (final k in keys) k: _sorted(value[k])}; }
    if (value is List) return value.map(_sorted).toList();
    return value;
  }

  Future<Map<String, Map>> _storageDirectory(Map<String, dynamic> config, String directory, int epoch,
      {bool allowMissing = false, bool includeSize = false, void Function()? charge}) async {
    final root = Uri.parse(config['root'] as String).resolve(directory);
    final entries = <String, Map>{}, visited = <Uri>{};
    var foundDirectory = false;
    Uri? page;
    do {
      if (!visited.add(page ?? root) || visited.length > 64) _fail('sync.cleanup.incomplete');
      charge?.call();
      final reply = await _request(config, directory, epoch, method: 'PROPFIND', listingPage: page,
        headers: {'Depth': '1', 'Content-Type': 'application/xml'}, limit: 8 * 1024 * 1024,
        body: utf8.encode('<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop>'
            '<d:resourcetype/><d:getetag/><d:getlastmodified/>'
            '${includeSize ? '<d:getcontentlength/>' : ''}</d:prop></d:propfind>'));
      if (reply.status == 404 && allowMissing && page == null) return {};
      if (reply.status != 207) _fail('sync.cleanup.incomplete');
      final rows = await _channel.invokeListMethod<dynamic>('androidDavParse', reply.body) ?? [];
      if (rows.isEmpty || rows.length > 10000) _fail('sync.cleanup.incomplete');
      for (final row in rows.cast<Map>()) {
        final url = root.resolve(row['href'].toString());
        if (url.origin != root.origin || url.hasQuery || url.hasFragment || url.userInfo.isNotEmpty) _fail('sync.cleanup.incomplete');
        if (url.path.replaceFirst(RegExp(r'/$'), '') == root.path.replaceFirst(RegExp(r'/$'), '')) {
          if (row['collection'] != true) _fail('sync.cleanup.incomplete');
          foundDirectory = true;
          continue;
        }
        if (!url.path.startsWith(root.path)) _fail('sync.cleanup.incomplete');
        var name = Uri.decodeComponent(url.path.substring(root.path.length));
        if (row['collection'] == true) name = name.replaceFirst(RegExp(r'/$'), '');
        if (name.isEmpty || name.contains('/') || name.contains('\\') || entries.containsKey(name)) _fail('sync.cleanup.incomplete');
        entries[name] = row;
      }
      if (entries.length > 10000) _fail('sync.cleanup.incomplete');
      final link = reply.headers.value('link') ?? '';
      final next = RegExp(r'<([^>]+)>\s*;\s*rel="next"', caseSensitive: false).allMatches(link).toList();
      if (next.length > 1 || (next.isEmpty && link.toLowerCase().contains('next')) ||
          (next.isEmpty && config['provider'] == 'nutstore' && rows.length >= 750)) _fail('sync.cleanup.incomplete');
      page = next.isEmpty ? null : (page ?? root).resolve(next.single.group(1)!);
    } while (page != null);
    if (!foundDirectory) _fail('sync.cleanup.incomplete');
    return entries;
  }

  bool _usesNutstoreCleanup(Map<String, dynamic> config) => config['provider'] == 'nutstore' ||
      Uri.tryParse(config['root'] as String? ?? '')?.host.toLowerCase() == 'dav.jianguoyun.com';

  /// 坚果云保险库由协作锁保护。写入暂停标记只约束其它 WebDAV，不拦截坚果云的设置和模板上传。
  bool _ignoresWritePause(Map<String, dynamic> config) => _usesNutstoreCleanup(config);

  Future<Map<String, String>> _pendingMoves(String location) async {
    final value = await _channel.invokeMethod<String>('androidSecureRead', 'move-queue-$location');
    return value == null ? {} : Map<String, String>.from(jsonDecode(value) as Map);
  }

  Future<void> _savePendingMoves(String location, Map<String, String> moves) =>
      _channel.invokeMethod<void>('androidSecureWrite', {
        'location': 'move-queue-$location',
        if (moves.isNotEmpty) 'password': jsonEncode(moves),
      });

  String? _storageRole(String path) {
    if (path == 'head.json') return 'head';
    if (path.startsWith('.credpivot-probe-')) return 'probe';
    if (path == '.credpivot-initializing') return 'gate';
    if (path.startsWith('snapshots/credpivot_') && path.endsWith('.ovb')) return 'pending';
    if (path.startsWith('$_pendingDeleteDirectory/credpivot_') && path.endsWith('.ovb')) return 'pendingDelete';
    if (path.startsWith('backups/head_') && path.endsWith('.json')) return 'historyRecord';
    if (path.startsWith('settings/')) return 'settings';
    return null;
  }

  Future<List<Map<String, dynamic>>> _storageFiles(Map<String, dynamic> config, int epoch) async {
    final files = <Map<String, dynamic>>[];
    final directories = [''];
    final managed = {'snapshots/', 'backups/', 'settings/', 'settings/templates/',
      if (_usesNutstoreCleanup(config)) '$_pendingDeleteDirectory/'};
    for (var index = 0; index < directories.length; index++) {
      final directory = directories[index];
      final entries = await _storageDirectory(config, directory, epoch, allowMissing: true, includeSize: true);
      for (final entry in entries.entries) {
        final path = '$directory${entry.key}', row = entry.value;
        if (row['collection'] == true && managed.contains('$path/')) directories.add('$path/');
        final role = _usesNutstoreCleanup(config) && _isPublishStage(path) ? 'publishStage' : _storageRole(path);
        if (role == null || (row['collection'] == true && role != 'gate')) continue;
        final size = int.tryParse(row['getcontentlength'].toString());
        DateTime? modified;
        try { modified = HttpDate.parse(row['getlastmodified'].toString()); } catch (_) {}
        files.add({'id': path, 'name': path, 'role': role,
          'bytes': role == 'gate' ? 0 : size != null && size >= 0 ? size : null,
          'time_ms': modified?.millisecondsSinceEpoch, 'deletable': false, 'suggested': false,
          'token': row['getetag']?.toString() ?? ''});
      }
    }
    return files;
  }

  Future<void> _checkStorage(Map<String, dynamic> config, int epoch, Object? limit, int bytes) async {
    if (limit is int) {
      if (bytes > limit) _fail('sync.storage.limitReached');
      var remaining = limit - bytes;
      for (final file in await _storageFiles(config, epoch)) {
        final size = file['bytes'];
        if (size is! int) _fail('sync.storage.usageUnknown');
        remaining -= size;
        if (remaining < 0) _fail('sync.storage.limitReached');
      }
    }
    final _DavReply reply;
    try {
      reply = await _request(config, '', epoch, method: 'PROPFIND', limit: 1024 * 1024,
        headers: {'Depth': '0', 'Content-Type': 'application/xml'},
        body: utf8.encode('<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:quota-available-bytes/></d:prop></d:propfind>'));
    } on PlatformException catch (e) {
      if (e.code == 'sync.errors.forbidden') return;
      rethrow;
    }
    if (reply.status != 207) return;
    List<dynamic>? rows;
    try { rows = await _channel.invokeListMethod<dynamic>('androidDavParse', reply.body); }
    on PlatformException { return; }
    if (rows == null || rows.length != 1 || rows.single is! Map) return;
    final row = rows.single as Map, root = Uri.parse(config['root'] as String);
    final resource = root.resolve(row['href'].toString());
    if (resource.origin != root.origin || resource.hasQuery || resource.hasFragment ||
        resource.userInfo.isNotEmpty || resource.path.replaceFirst(RegExp(r'/$'), '') != root.path.replaceFirst(RegExp(r'/$'), '')) return;
    final available = int.tryParse(row['quota-available-bytes'].toString());
    if (available != null && available >= 0 && bytes > available) _fail('sync.storage.providerFull');
  }

  Future<Map<String, dynamic>> _manageStorage(Map<String, dynamic> config, Map<String, dynamic> args, int epoch,
      {bool resume = false}) async {
    if (args['location'] != config['location']) _fail('sync.cleanup.changed');
    final location = config['location'] as String;
    final nutstore = _usesNutstoreCleanup(config);
    final queued = resume && nutstore ? await _pendingMoves(location) : <String, String>{};
    if (resume && queued.isEmpty) return {'has_pending_moves': false};
    final selected = resume ? <String, dynamic>{} : Map<String, dynamic>.from(args['selected'] as Map? ?? {});
    final readConfig = {...config, '_sync_scope': 'connection'};
    final rows = await _storageFiles(readConfig, epoch);
    final status = await _agent({'type': 'sync_status'});
    final allowed = !nutstore && args['allow_delete'] == true && status['connected'] == true &&
        status['location'] == config['location'] && await _scopeAllowed(config, writing: true) &&
        (await _writePauseStatus(config['location'] as String?))['writes_paused'] == false;
    if ((resume || selected.isNotEmpty) && !allowed) _fail('sync.cleanup.changed');
    Map<String, dynamic>? current;
    try {
      current = await _read(readConfig, const {}, epoch);
      if (current['head'] is! Map || current['etag'] is! String) {
        if (resume || selected.isNotEmpty) _fail('sync.cleanup.changed');
        return {'files': rows, 'unverified': rows.isNotEmpty};
      }
      final head = Map<String, dynamic>.from(current['head'] as Map);
      await _agent({'type': 'sync_check_compatibility', 'location': config['location'],
        'head': head, 'remote_file': current['remote_file'], 'current': true});
      final currentSnapshot = _snapshot(head);
      for (final row in rows) {
        if (row['id'] == currentSnapshot) {
          final lineage = head['lineage'];
          row['role'] = 'current';
          if (lineage is Map) row.addAll({'sequence': lineage['sequence'], 'revision': head['revision']});
        }
      }
      if (selected.isNotEmpty) await _agent({'type': 'sync_control_authorize'});
      final result = await _cleanup(readConfig, {...args, 'head': head, 'etag': current['etag']}, epoch,
          files: rows, selected: selected, allowDelete: allowed, resumeMoves: resume ? queued : null);
      return {...result, if (nutstore) 'has_pending_moves': (await _pendingMoves(location)).isNotEmpty};
    } on AgentException {
      if (resume || selected.isNotEmpty) rethrow;
      return {'files': rows, 'unverified': true};
    } on PlatformException catch (problem) {
      if (resume || selected.isNotEmpty || !const ['sync.cleanup.incomplete', 'sync.cleanup.changed',
          'sync.errors.etagMissing', 'sync.errors.etagWeak', 'sync.errors.etagFormat', 'sync.errors.format',
          'sync.errors.integrity', 'sync.errors.clientUpgrade'].contains(problem.code)) rethrow;
      return {'files': rows, 'unverified': true};
    } finally {
      await SyncCiphertext.release(current?['remote_file']);
    }
  }

  /// 与桌面端相同的两阶段淘汰：先标记，读取窗口结束后才移动或删除快照。
  Future<Map<String, dynamic>> _cleanup(Map<String, dynamic> config, Map<String, dynamic> args, int epoch,
      {List<Map<String, dynamic>>? files, Map<String, dynamic> selected = const {}, bool allowDelete = false,
      Map<String, String>? resumeMoves}) async {
    selected = Map.of(selected);
    final manual = files != null;
    final nutstore = _usesNutstoreCleanup(config);
    if (!manual && nutstore) return {'completed': true};
    final moveToPendingDelete = manual && nutstore;
    final approvedMoves = <String, String>{};
    Map<String, String> deleteHeaders(String etag) {
      if (!nutstore) return {'If-Match': etag};
      // 坚果云忽略 DELETE 的 If-Match，DAV If 中的 ETag 必须带引号。
      final quoted = etag.startsWith('"') ? etag : '"$etag"';
      return {'If': '([$quoted])'};
    }
    final status = await _agent({'type': 'sync_status'});
    if (args['location'] != config['location'] || (!manual && (status['connected'] != true ||
        status['location'] != config['location'] || status['pending_upload'] == true)) ||
        args['head'] is! Map || args['etag'] is! String) _fail('sync.cleanup.changed');
    final head = Map<String, dynamic>.from(args['head'] as Map), tag = args['etag'] as String;
    final currentSnapshot = _snapshot(head);
    final deleteAttempt = kDebugMode && selected.isNotEmpty ? _nonce() : null;
    void logDelete(String stage, {String? file, int? status}) {
      if (deleteAttempt == null) return;
      debugPrint('webdav_delete attempt=$deleteAttempt stage=$stage file=${file ?? '-'} status=${status ?? 0}');
    }
    if (_cleanupLocation != config['location']) {
      _cleanupLocation = config['location'] as String;
      _cleanupDue = DateTime.fromMillisecondsSinceEpoch(0); _historyReferences.clear(); _cleanupDeleteVerifiedForNutstore = null;
    }
    if (!manual && DateTime.now().isBefore(_cleanupDue)) return {'throttled': true};
    if (!manual) _cleanupDue = DateTime.now().add(const Duration(minutes: 15));
    var remaining = manual ? 50000 : 64;
    Future<_DavReply> request(String path, {String method = 'GET', List<int>? body, Map<String, String> headers = const {},
        int limit = 64 * 1024, SyncCiphertext? outputFile, bool digest = false}) async {
      if (remaining-- <= 0) _fail('sync.cleanup.deferred');
      return _request(config, path, epoch, method: method, body: body, headers: headers, limit: limit,
          outputFile: outputFile, digest: digest);
    }
    Future<_DavReply> current() async {
      final observed = await _currentCommit(config, epoch);
      if (remaining-- <= 0) _fail('sync.cleanup.deferred');
      if (observed == null || _commitToken(observed) != tag ||
          jsonEncode(_sorted(observed.head)) != jsonEncode(_sorted(head))) _fail('sync.cleanup.changed');
      return observed.reply;
    }
    List<_DavEntry> listing(String directory, Map<String, Map> listed) {
      final entries = <_DavEntry>[];
      for (final entry in listed.entries) {
        final name = entry.key, row = entry.value;
        if (row['collection'] == true || (directory == 'snapshots/' && _storageRole('snapshots/$name') != 'pending')) continue;
        // 不删除未知文件；缺少可靠时间或 ETag 的本应用文件也不能猜测其状态。
        final owned = directory.isEmpty ? RegExp(r'^\.credpivot-probe-[0-9a-fA-F-]{36}$').hasMatch(name)
          : RegExp(directory == 'backups/' ? r'^head_(\d+|\d{8}T\d{6}Z)_[0-9a-fA-F-]{36}\.json$'
              : r'^credpivot_(\d+|\d{8}T\d{6}Z)_[0-9a-fA-F-]{36}\.ovb$').hasMatch(name);
        if (!owned) {
          if (manual && directory == 'backups/') _fail('sync.cleanup.incomplete');
          continue;
        }
        final entryTag = row['getetag']?.toString() ?? '';
        DateTime modified;
        try { modified = HttpDate.parse(row['getlastmodified'].toString()); } catch (_) { _fail('sync.cleanup.incomplete'); }
        _validatedTag(entryTag);
        if (directory.isNotEmpty) {
          final raw = name.split('_')[1];
          final intDate = int.tryParse(raw);
          DateTime? created;
          if (intDate != null && intDate > 0 && intDate <= 253402300799000) { created = DateTime.fromMillisecondsSinceEpoch(intDate, isUtc: true); }
          else if (RegExp(r'^\d{8}T\d{6}Z$').hasMatch(raw)) {
            created = DateTime.tryParse('${raw.substring(0, 4)}-${raw.substring(4, 6)}-${raw.substring(6, 8)}T${raw.substring(9, 11)}:${raw.substring(11, 13)}:${raw.substring(13, 15)}Z');
          }
          if (created == null) _fail('sync.cleanup.incomplete');
          if (created.isAfter(modified)) modified = created;
        }
        entries.add(_DavEntry('$directory$name', entryTag, modified));
      }
      return entries;
    }
    Future<void> remove(_DavEntry entry) async {
      if (_cleanupDeleteVerifiedForNutstore != nutstore) _fail('sync.cleanup.deleteUnsupported');
      if (remaining < 3) _fail('sync.cleanup.deferred');
      await current();
      logDelete('file_start', file: entry.path);
      final deleted = await request(entry.path, method: 'DELETE', headers: deleteHeaders(entry.etag), limit: 1024);
      logDelete('delete_response', file: entry.path, status: deleted.status);
      if (![200, 204, 404].contains(deleted.status) || (await request(entry.path, limit: 1024)).status != 404) _fail('sync.cleanup.changed');
    }
    try {
      final observed = await current();
      DateTime serverTime;
      try { serverTime = HttpDate.parse(observed.headers.value('date') ?? ''); } catch (_) { _fail('sync.cleanup.incomplete'); }
      final now = serverTime.isBefore(DateTime.now()) ? serverTime : DateTime.now();
      final historyCutoff = now.subtract(const Duration(days: 30));
      final orphanCutoff = now.subtract(const Duration(days: 7));
      final readCutoff = now.subtract(const Duration(minutes: 10));
      final root = await _storageDirectory(config, '', epoch, charge: () {
        if (remaining-- <= 0) _fail('sync.cleanup.deferred');
      });
      final history = await _storageDirectory(config, 'backups/', epoch, allowMissing: true, charge: () {
        if (remaining-- <= 0) _fail('sync.cleanup.deferred');
      });
      final snapshotFiles = await _storageDirectory(config, 'snapshots/', epoch, allowMissing: true, charge: () {
        if (remaining-- <= 0) _fail('sync.cleanup.deferred');
      });
      final backups = listing('backups/', history), snapshots = listing('snapshots/', snapshotFiles),
          probes = listing('', root);
      final snapshotsByPath = {for (final e in snapshots) e.path: e};
      final paths = backups.map((e) => e.path).toSet();
      _historyReferences.removeWhere((key, _) => !paths.contains(key));
      for (final entry in backups) {
        if (_historyReferences[entry.path]?.etag == entry.etag) continue;
        final reply = await request(entry.path, headers: {'If-Match': entry.etag});
        if (reply.status != 200 || _tag(reply) != entry.etag) _fail('sync.cleanup.incomplete');
        final object = _json(reply);
        if (object['format'] == 'credpivot-sync') {
          _historyReferences[entry.path] = _DavHistory(entry.etag, _snapshot(object), object, null, false, false);
          continue;
        }
        if (object['format'] != 'credpivot-history' || object['version'] != 1 || object['head'] is! Map ||
            object['important'] is! bool || object['retired'] is! bool) _fail('sync.cleanup.incomplete');
        final storedHead = Map<String, dynamic>.from(object['head'] as Map);
        final published = object['published_at_ms'];
        if (published != null && (published is! num || !published.isFinite || published <= 0 || published > 253402300799000)) _fail('sync.cleanup.incomplete');
        _historyReferences[entry.path] = _DavHistory(entry.etag, _snapshot(storedHead), storedHead,
          published == null ? null : DateTime.fromMillisecondsSinceEpoch((published as num).toInt(), isUtc: true),
          object['important'] == true, object['retired'] == true);
      }
      final refs = Map<String, _DavHistory>.from(_historyReferences);
      DateTime date(_DavEntry entry) => refs[entry.path]!.published ?? snapshotsByPath[refs[entry.path]!.snapshot]?.modified ?? entry.modified;
      final active = backups.where((e) => !refs[e.path]!.retired).toList()
        ..sort((a, b) { final order = date(b).compareTo(date(a)); return order != 0 ? order : a.path.compareTo(b.path); });
      final canonical = <String, _DavEntry>{};
      for (final e in active) {
        final ref = refs[e.path]!, previous = canonical[refs[e.path]!.snapshot];
        if (previous == null || (ref.important && !refs[previous.path]!.important)) canonical[ref.snapshot] = e;
      }
      final retained = <String>{}, days = <String, int>{};
      var recent = 0;
      final dailyCount = config['daily_history_count'] as int? ?? 5;
      if (dailyCount < 3 || dailyCount > 99) _fail('sync.errors.dailyHistoryCount');
      for (final e in active) {
        final ref = refs[e.path]!, published = date(e);
        if (canonical[ref.snapshot]?.path != e.path || published.isBefore(historyCutoff)) continue;
        if (ref.snapshot == currentSnapshot) { if (ref.important) retained.add(e.path); continue; }
        if (published.isAfter(now)) { retained.add(e.path); continue; }
        if (recent++ < 5) retained.add(e.path);
        final day = published.toUtc().toIso8601String().split('T').first, count = days[published.toUtc().toIso8601String().split('T').first] ?? 0;
        if ((days.containsKey(day) || days.length < 30) && count < dailyCount) { retained.add(e.path); days[day] = count + 1; }
        if (ref.important) retained.add(e.path);
      }
      var retiring = active.where((e) => !retained.contains(e.path) && e.modified.isBefore(readCutoff)).toList();
      var retired = backups.where((e) => refs[e.path]!.retired && e.modified.isBefore(readCutoff)).toList();
      final protected = {currentSnapshot, ...active.map((e) => refs[e.path]!.snapshot)};
      final managed = refs.values.map((e) => e.snapshot).toSet();
      var unused = snapshots.where((e) => !managed.contains(e.path) && e.path != currentSnapshot && e.modified.isBefore(orphanCutoff)).toList();
      var abandoned = probes.where((e) => e.modified.isBefore(orphanCutoff)).toList();
      if (files != null) {
        final listedHistory = files.where((row) => row['role'] == 'historyRecord').map((row) => row['id']).toSet();
        final safeListing = listedHistory.length == backups.length && backups.every((entry) => listedHistory.contains(entry.path));
        final knownHead = status['known_head'];
        final knownSnapshot = knownHead is Map<String, dynamic> ? _snapshot(knownHead) : null;
        final activeBySnapshot = <String, List<_DavEntry>>{}, retiredBySnapshot = <String, List<_DavEntry>>{};
        for (final entry in backups) {
          final ref = refs[entry.path]!;
          (ref.retired ? retiredBySnapshot : activeBySnapshot).putIfAbsent(ref.snapshot, () => []).add(entry);
        }
        final automaticRetire = retiring.map((entry) => entry.path).toSet();
        final orphanPaths = unused.map((entry) => entry.path).toSet();
        final historyVerified = orphanPaths.isEmpty || (await _agent({
          'type': 'sync_verify_history', 'location': config['location'],
          'heads': refs.values.map((ref) => ref.head).toList(),
        }))['verified'] == true;
        final probePaths = {for (final entry in abandoned) entry.path: entry.etag};
        final backupsByPath = {for (final entry in backups) entry.path: entry};
        final recovery = active.where((entry) {
          final path = refs[entry.path]!.snapshot;
          return path != currentSnapshot && snapshotsByPath.containsKey(path);
        }).firstOrNull;
        final accepted = <String, String>{};
        final displayedQueue = moveToPendingDelete && selected.isEmpty && resumeMoves == null
            ? await _pendingMoves(config['location'] as String) : const <String, String>{};
        for (final row in files) {
          final path = row['id'] as String, snapshot = snapshotsByPath[path];
          final live = activeBySnapshot[path] ?? const [], removed = retiredBySnapshot[path] ?? const [];
          bool important(_DavEntry entry) => refs[entry.path]!.important && !date(entry).isBefore(historyCutoff);
          var role = row['role'] as String, eligible = false, suggested = false;
          if (path == currentSnapshot) {
            role = 'current';
          } else if (path == knownSnapshot) {
            role = 'recovery';
          } else if (snapshot != null && live.isNotEmpty) {
            final protectedHistory = live.any(important) || (moveToPendingDelete && removed.any(important));
            role = protectedHistory ? 'protected' : recovery != null && refs[recovery.path]!.snapshot == path ? 'recovery' : 'history';
            eligible = role == 'history' && live.every((entry) => entry.modified.isBefore(readCutoff));
            suggested = eligible && live.every((entry) => automaticRetire.contains(entry.path));
            row['time_ms'] = date(live.first).millisecondsSinceEpoch;
          } else if (snapshot != null && removed.isNotEmpty) {
            final protectedRetired = removed.any(important);
            role = protectedRetired ? 'protected' : 'retired';
            eligible = !protectedRetired && snapshot.modified.isBefore(readCutoff) &&
                removed.every((entry) => entry.modified.isBefore(readCutoff));
            suggested = eligible;
          } else if ((historyVerified && orphanPaths.contains(path)) || probePaths.containsKey(path)) {
            role = historyVerified && orphanPaths.contains(path) ? 'orphan' : 'probe';
            eligible = suggested = true;
          } else if (refs[path] != null) {
            final ref = refs[path]!;
            role = ref.retired ? 'retiredRecord' : ref.important ? 'protectedRecord' : 'historyRecord';
            row['time_ms'] = date(backupsByPath[path]!).millisecondsSinceEpoch;
          }
          final knownTag = snapshot?.etag ?? probePaths[path];
          final rawTag = row['token'];
          final token = '$rawTag:$role';
          final deletable = allowDelete && safeListing && eligible && knownTag != null && knownTag == rawTag &&
              (!moveToPendingDelete || role == 'history' || role == 'retired');
          final queuedApproval = displayedQueue[path];
          final queued = queuedApproval != null && (role == 'retired' || queuedApproval.startsWith('{'));
          row.addAll({'role': role, 'token': token, 'deletable': deletable && !queued,
            'suggested': deletable && !queued && suggested, if (queued) 'move_queued': true});
          if (selected.isEmpty && path != currentSnapshot && snapshot?.etag == rawTag) {
            final entries = [...live, ...removed];
            final version = refs[entries.firstOrNull?.path]?.head;
            final lineage = version?['lineage'], revision = version?['revision'];
            final sequence = lineage is Map ? lineage['sequence'] : null;
            if (sequence is int && sequence > 0 && revision is String &&
                entries.skip(1).every((entry) =>
                  jsonEncode(_sorted(refs[entry.path]!.head)) == jsonEncode(_sorted(version)))) {
              row.addAll({'sequence': sequence, 'revision': revision});
            }
          }
          if (deletable) accepted[path] = token;
        }
        if (resumeMoves != null) {
          if (!safeListing) _fail('sync.cleanup.changed');
          final remainingMoves = Map.of(resumeMoves);
          var movedCount = 0, unconfirmed = 0, missing = 0;
          for (final entry in resumeMoves.entries) {
            final path = entry.key;
            final retiredRefs = retiredBySnapshot[path] ?? const <_DavEntry>[];
            final liveRefs = activeBySnapshot[path] ?? const <_DavEntry>[];
            final history = [...liveRefs, ...retiredRefs];
            final approval = entry.value.startsWith('{') ? jsonDecode(entry.value) as Map : null;
            final expectedHash = approval?['sha256'] ?? entry.value;
            if (approval != null && now.millisecondsSinceEpoch < (approval['after'] as int)) continue;
            if (approval == null && retiredRefs.any((ref) => !ref.modified.isBefore(readCutoff))) continue;
            final referenceTags = {for (final ref in history) ref.path: ref.etag};
            if (path == currentSnapshot || path == knownSnapshot || history.isEmpty ||
                (approval == null ? liveRefs.isNotEmpty : jsonEncode(_sorted(referenceTags)) != jsonEncode(_sorted(approval['refs']))) ||
                history.any((ref) => refs[ref.path]!.head['sha256'] != expectedHash)) {
              unconfirmed++;
              continue;
            }
            final destination = '$_pendingDeleteDirectory/${path.split('/').last}';
            final snapshot = snapshotsByPath[path];
            if (snapshot != null) {
              if (!accepted.containsKey(path)) { unconfirmed++; continue; }
              final source = await request(path, limit: 64 * 1024 * 1024, digest: true);
              if (source.status != 200 || _tag(source) != snapshot.etag || source.digest != expectedHash) {
                unconfirmed++;
                continue;
              }
              await _directory(config, '$_pendingDeleteDirectory/', epoch);
              final observedBackups = await _storageDirectory(config, 'backups/', epoch);
              if (observedBackups.length != backups.length || observedBackups.entries.any((ref) =>
                  ref.value['collection'] == true || refs['backups/${ref.key}']?.etag != ref.value['getetag'])) {
                _fail('sync.cleanup.changed');
              }
              await current();
              final moved = await _move(config, path, destination, epoch);
              if (![200, 201, 204, 404, 409, 412].contains(moved.status)) { unconfirmed++; continue; }
            }
            final original = await request(path, limit: 64 * 1024 * 1024, digest: true);
            final target = await request(destination, limit: 64 * 1024 * 1024, digest: true);
            if (original.status == 404 && target.status == 404) { missing++; continue; }
            if (original.status != 404 || target.status != 200 || target.digest != expectedHash) {
              unconfirmed++;
              continue;
            }
            movedCount++;
            remainingMoves.remove(path);
            await _savePendingMoves(config['location'] as String, remainingMoves);
          }
          return {'completed': unconfirmed == 0 && missing == 0, 'moved': movedCount,
            'move_unconfirmed': unconfirmed, 'move_missing': missing};
        } else if (selected.isEmpty) {
          final storageSnapshots = files.where((row) => _storageRole(row['id'] as String) == 'pending').map((row) => row['id']).toSet();
          final listedSnapshots = snapshotFiles.entries.where((entry) => entry.value['collection'] != true &&
              _storageRole('snapshots/${entry.key}') == 'pending').map((entry) => 'snapshots/${entry.key}').toSet();
          final lineage = head['lineage'];
          return {'files': files, if (!safeListing || !historyVerified) 'unverified': true,
            if (moveToPendingDelete) 'pending_delete_directory': _pendingDeleteDirectory,
            if (!moveToPendingDelete && _cleanupDeleteVerifiedForNutstore != nutstore && accepted.isNotEmpty) 'verify_delete': true,
            if (safeListing && historyVerified && storageSnapshots.length == listedSnapshots.length &&
                storageSnapshots.containsAll(listedSnapshots) && lineage is Map) 'recent_versions': lineage['recent']};
        }
        if (selected.entries.any((entry) => entry.value is! String || accepted[entry.key] != entry.value)) _fail('sync.cleanup.changed');
        logDelete('selection_verified');
        for (final path in selected.keys) {
          final entries = [...?activeBySnapshot[path], ...?retiredBySnapshot[path]];
          final reference = entries.firstOrNull;
          if (reference == null) continue;
          final version = refs[reference.path]!.head;
          if (moveToPendingDelete && !entries.skip(1).every((entry) =>
              jsonEncode(_sorted(refs[entry.path]!.head)) == jsonEncode(_sorted(version)))) {
            _fail('sync.cleanup.changed');
          }
          final snapshot = snapshotsByPath[path]!;
          final file = await SyncCiphertext.create();
          try {
            final reply = await request(path, headers: {'If-Match': snapshot.etag}, limit: 64 * 1024 * 1024, outputFile: file);
            if (reply.status != 200 || _tag(reply) != snapshot.etag) _fail('sync.cleanup.changed');
            await _agent({'type': 'sync_check_compatibility', 'location': config['location'],
              'head': version, 'remote_file': file.ticket});
          } finally { await file.dispose(); }
          if (moveToPendingDelete) {
            approvedMoves[path] = jsonEncode({'sha256': version['sha256'],
              'after': ((activeBySnapshot[path]?.isNotEmpty ?? false) ? now.add(const Duration(minutes: 10)) : now).millisecondsSinceEpoch,
              'refs': {for (final entry in entries) entry.path: entry.etag}});
          }
        }
        if (moveToPendingDelete) {
          final location = config['location'] as String;
          final queued = await _pendingMoves(location);
          await _savePendingMoves(location, {...queued, ...approvedMoves});
          return {'completed': true, 'retiring': approvedMoves.length};
        }
        retiring = active.where((entry) => selected.containsKey(refs[entry.path]!.snapshot)).toList();
        retired = retired.where((entry) => selected.containsKey(refs[entry.path]!.snapshot) &&
            !protected.contains(refs[entry.path]!.snapshot)).toList();
        unused = unused.where((entry) => selected.containsKey(entry.path)).toList();
        abandoned = abandoned.where((entry) => selected.containsKey(entry.path)).toList();
      }
      if (retiring.isEmpty && retired.isEmpty && unused.isEmpty && abandoned.isEmpty) return {'completed': true};
      if (nutstore) _fail('sync.cleanup.changed');
      if (_cleanupDeleteVerifiedForNutstore != nutstore) {
        final path = '.credpivot-probe-${_nonce()}';
        final bytes = utf8.encode(_nonce());
        try {
          final made = await request(path, method: 'PUT', body: bytes, limit: 1024);
          if (![200, 201, 204].contains(made.status)) _fail('sync.cleanup.probeCreateFailed');
          final original = await request(path, limit: 1024);
          if (original.status != 200 || !_same(original.body, bytes)) _fail('sync.cleanup.probeReadbackFailed');
          final realTag = _tag(original), invalid = _nonce();
          final wrongTag = !nutstore || realTag.startsWith('"') ? '"$invalid"' : invalid;
          final wrongUpdate = await request(path, method: 'PUT', body: utf8.encode(_nonce()), headers: {'If-Match': wrongTag}, limit: 1024);
          if (wrongUpdate.status != 412) _fail('sync.cleanup.retireUnsupported');
          final updated = await request(path, limit: 1024);
          if (updated.status != 200 || !_same(updated.body, bytes) || _tag(updated) != realTag) _fail('sync.cleanup.retireUnsupported');
          final wrongDelete = await request(path, method: 'DELETE', headers: deleteHeaders(wrongTag), limit: 1024);
          final unchanged = await request(path, limit: 1024);
          if (wrongDelete.status != 412 || unchanged.status != 200 || !_same(unchanged.body, bytes) || _tag(unchanged) != realTag) _fail('sync.cleanup.deleteUnsupported');
          final deleted = await request(path, method: 'DELETE', headers: deleteHeaders(realTag), limit: 1024);
          if (![200, 204].contains(deleted.status) || (await request(path, limit: 1024)).status != 404) _fail('sync.cleanup.probeRemovalFailed');
          if (epoch != _epoch) _fail(_cancellationKey);
          _cleanupDeleteVerifiedForNutstore = nutstore;
        } catch (_) {
          // 补偿仅针对本次随机创建的探测文件。
          try { await _request(config, path, epoch, method: 'DELETE', limit: 1024); } catch (_) {}
          rethrow;
        }
      }
      var marked = 0, deletedHeads = 0, deletedSnapshots = 0, deletedProbes = 0;
      for (final e in retiring) {
        if (remaining < 3) _fail('sync.cleanup.deferred');
        await current();
        final ref = refs[e.path]!;
        final marker = {'format': 'credpivot-history', 'version': 1, 'head': ref.head, 'important': ref.important,
          'retired': true, 'published_at_ms': date(e).millisecondsSinceEpoch};
        final body = utf8.encode(jsonEncode(marker));
        final changed = await request(e.path, method: 'PUT', body: body, headers: {'If-Match': e.etag, 'Content-Type': 'application/json'}, limit: 1024);
        logDelete('retire_response', file: e.path, status: changed.status);
        final verified = await request(e.path);
        if (![200, 204].contains(changed.status) || verified.status != 200 || !_same(verified.body, body)) _fail('sync.cleanup.changed');
        _historyReferences[e.path] = _DavHistory(_tag(verified), ref.snapshot, ref.head, date(e), ref.important, true); marked++;
      }
      final removed = <String>{};
      for (final e in retired) {
        final reference = refs[e.path]!;
        final path = reference.snapshot, snapshot = snapshotsByPath[reference.snapshot];
        if (!protected.contains(path) && snapshot != null && !removed.contains(path)) {
          if (!snapshot.modified.isBefore(readCutoff)) continue;
          await remove(snapshot);
          deletedSnapshots++;
          removed.add(path);
        }
        await remove(e); _historyReferences.remove(e.path); deletedHeads++;
      }
      for (final e in unused) { await remove(e); deletedSnapshots++; }
      for (final e in abandoned) { await remove(e); deletedProbes++; }
      return {'completed': true, 'retired_heads': marked, 'deleted_heads': deletedHeads, 'deleted_snapshots': deletedSnapshots, 'deleted_probes': deletedProbes,
        if (manual) 'deleted': deletedSnapshots + deletedProbes,
        if (manual) 'retiring': retiring.map((entry) => refs[entry.path]!.snapshot).toSet().length};
    } on PlatformException catch (error) {
      if (!manual && error.code == 'sync.cleanup.deferred') _cleanupDue = DateTime.now().add(const Duration(minutes: 5));
      rethrow;
    }
  }

  Future<Map<String, dynamic>> _publishTemplate(Map<String, dynamic> original, int epoch) async {
    await _agent({'type': 'sync_control_authorize'});
    final config = {...original, '_sync_scope': 'template'};
    if (!_ignoresWritePause(config) && _verifiedLocation != config['location']) await _probe(config, epoch, []);
    const path = 'settings/templates/android.json';
    final template = (await _agent({'type': 'settings_template_get'}))['template'];
    if (template is! Map) _fail('sync.errors.settingsRead');
    final bytes = utf8.encode(jsonEncode(_sorted(template)));
    if (bytes.length > 4 * 1024 * 1024) _fail('sync.errors.responseTooLarge');
    final remote = await _request(config, path, epoch, limit: 4 * 1024 * 1024);
    if (![200, 404].contains(remote.status)) _fail('sync.errors.settingsRead');
    await _directory(config, 'settings/', epoch);
    await _directory(config, 'settings/templates/', epoch);
    if (remote.status == 404) {
      final staged = '.credpivot-probe-${_nonce()}';
      try {
        await _unique(config, staged, bytes, epoch);
        final moved = await _move(config, staged, path, epoch);
        if (moved.status != 201) _fail('sync.errors.remoteChanged');
      } finally { try { await _request(config, staged, epoch, method: 'DELETE', limit: 1024); } catch (_) {} }
    } else {
      final uploaded = await _request(config, path, epoch, method: 'PUT', body: bytes,
        headers: {'If-Match': _tag(remote), 'Content-Type': 'application/json'}, limit: 1024);
      if (![200, 201, 204].contains(uploaded.status)) _fail('sync.errors.settingsWrite');
    }
    final visible = await _request(config, path, epoch, limit: 4 * 1024 * 1024);
    if (visible.status != 200 || !_same(visible.body, bytes)) _fail('sync.errors.integrity');
    return {'published': true};
  }

  Future<Map<String, dynamic>> invoke(String method, [Map<String, dynamic>? arguments]) async {
    if (method == 'webdavCancel' || method == 'webdavTestCancel') {
      cancel(reason: method == 'webdavTestCancel' ? 'sync.test.cancelled' : 'sync.errors.locked');
      return {};
    }
    final args = arguments ?? <String, dynamic>{};
    final finalCommit = method == 'webdavPublish' && args['commit_put'] == true;
    if (_busy) {
      if (finalCommit) return _headNotAttempted('sync.errors.busy');
      _fail('sync.errors.busy');
    }
    _busy = true;
    _bootstrapRead = method == 'webdavBootstrapRead' || method == 'webdavBootstrapTemplate';
    final epoch = _epoch;
    final headOnly = method == 'webdavRead' && args['head_only'] == true;
    final compatibilityOnly = method == 'webdavRead' && (headOnly || args['compatibility_only'] == true);
    final checks = <Map<String, dynamic>>[];
    try {
      if (finalCommit) {
        final Map<String, dynamic> config;
        try {
          await _check(epoch);
          final settings = await _settings();
          config = Map<String, dynamic>.from(settings['webdav'] as Map? ?? {});
        } on PlatformException catch (error) {
          return _headNotAttempted(error.code);
        } on AgentException catch (error) {
          return _headNotAttempted(_agentFailureCode(error));
        } catch (_) {
          return _headNotAttempted('sync.errors.operation');
        }
        return await _commitLockedHead(config, args, epoch);
      }
      if (compatibilityOnly) {
        final access = await _agent({'type': 'sync_compatibility_access'});
        final webdav = access['webdav'], policy = access['policy'];
        if (webdav is! Map || policy is! Map ||
            (headOnly && args['expected_location']!=null && args['expected_location']!=webdav['location'])) {
          _fail('sync.errors.configuration');
        }
        final config = {...Map<String, dynamic>.from(webdav), '_sync_policy': policy, '_compatibility_only': true};
        return await _read(config, {'head_only':headOnly}, epoch);
      }
      await _check(epoch);
      if (_bootstrapRead) {
        final draft = await _normalize(args);
        final password = args['password']?.toString() ?? '';
        if (password.isEmpty) _fail('sync.errors.passwordMissing');
        final config = {...draft, '_password': password, '_sync_policy': args['sync_policy']};
        if (method == 'webdavBootstrapTemplate') {
          final reply = await _request({...config, '_sync_scope': 'template'}, 'settings/templates/android.json', epoch, limit: 4 * 1024 * 1024);
          if (reply.status == 404) return {};
          if (reply.status != 200) _fail('sync.errors.settingsRead');
          return {'template': _json(reply)};
        }
        return {...await _read(config, args, epoch), 'configuration': draft};
      }
      final settings = await _settings();
      var config = Map<String, dynamic>.from(settings['webdav'] as Map? ?? {});
      if (method == 'webdavSettings') {
        return {...config,
          'password_saved': config.isNotEmpty && (await _channel.invokeMethod<String>('androidSecureRead', config['location'])) != null,
          if (_usesNutstoreCleanup(config) && config['location'] is String)
            'has_pending_moves': (await _pendingMoves(config['location'] as String)).isNotEmpty,
          ...await _writePauseStatus(config['location'] as String?, nutstore: _usesNutstoreCleanup(config)),
        };
      }
      if (method == 'webdavRemove') {
        await _agent({'type': 'sync_disconnect'});
        settings['webdav'] = null;
        await _agent({'type': 'app_settings_set', 'settings': settings});
        if (config['location'] case final String location) {
          await _channel.invokeMethod('androidSecureWrite', {'location': location});
          if (_usesNutstoreCleanup(config)) await _savePendingMoves(location, {});
        }
        _verifiedLocation = null;
        _testedDraft = null;
        _cleanupLocation = null; _cleanupDeleteVerifiedForNutstore = null; _historyReferences.clear();
        return {'removed': true};
      }
      if (method == 'webdavSave' || method == 'webdavTest') {
        await _agent({'type': 'sync_control_authorize'});
        final next = await _normalize(args);
        final supplied = (args['password'] ?? '').toString();
        final old = await _channel.invokeMethod<String>('androidSecureRead', next['location']);
        final password = supplied.isNotEmpty ? supplied : old;
        if (password == null || password.isEmpty) _fail('sync.errors.passwordMissing');
        final location = next['location'] as String;
        final draft = {...next, '_password': password, '_sync_policy': args['sync_policy'], '_sync_scope': 'connection'};
        final nutstore = _usesNutstoreCleanup(draft);
        final newNutstoreTarget = nutstore && config['location'] != location && await _scopeAllowed(draft, writing: true);
        if (method == 'webdavTest') {
          _testedDraft = null;
          final identity = await _draftIdentity(draft, password);
          final writable = !nutstore && await _scopeAllowed(draft, writing: true);
          if (writable) { await _probe({...draft, '_manual_probe': true}, epoch, checks, cache: false); }
          else {
            if (newNutstoreTarget) {
              await _directory({...draft, 'root': draft['server_url']}, '', epoch, create: false, directory: 'endpoint');
            }
            await _directory(draft, '', epoch, create: false, allowMissing: newNutstoreTarget);
            checks.add({'key': 'readOnly', 'passed': true});
          }
          await _check(epoch);
          _testedDraft = (identity: identity, writable: writable);
          return {'ok': true, 'checks': checks, 'initial_creation': writable ? 'move' : ''};
        }
        final testedDraft = _testedDraft;
        final reuse = args['verify'] == false && testedDraft != null && testedDraft.identity == await _draftIdentity(draft, password);
        final shouldVerify = !reuse && (args.containsKey('verify') || supplied.isNotEmpty ||
          config['location'] != location || config['provider'] != next['provider']);
        var writable = reuse && testedDraft.writable;
        if (shouldVerify) {
          writable = !nutstore && await _scopeAllowed(draft, writing: true);
          if (writable) { await _probe(draft, epoch, checks, cache: false); }
          else if (!newNutstoreTarget) { await _directory(draft, '', epoch, create: false); }
        }
        if (newNutstoreTarget) await _ensureTargetDirectory(draft, epoch);
        await _check(epoch);
        final oldPolicy = (await _agent({'type': 'sync_policy_get', 'location': next['location']}))['policy'];
        await _channel.invokeMethod('androidSecureWrite', {'location': next['location'], 'password': password});
        settings['webdav'] = next;
        try {
          if (args['sync_policy'] != null) await _agent({'type': 'sync_policy_set', 'location': next['location'], 'policy': args['sync_policy']});
          await _agent({'type': 'app_settings_set', 'settings': settings});
        } catch (_) {
          try { await _agent({'type': 'sync_policy_set', 'location': next['location'], 'policy': oldPolicy}); }
          finally { await _channel.invokeMethod('androidSecureWrite', {'location': next['location'], 'password': old}); }
          rethrow;
        }
        if (reuse || shouldVerify) {
          _testedDraft = null;
          _cleanupDeleteVerifiedForNutstore = null;
          if (reuse && writable && _blockedWrites.remove(location)) {
            try { await _saveProbeJournal(); }
            catch (_) { _blockedWrites.add(location); rethrow; }
          }
          if (epoch == _epoch) _verifiedLocation = writable ? location : null;
        }
        return {...next, 'password_saved': true, ...await _writePauseStatus(location, nutstore: _usesNutstoreCleanup(next))};
      }
      if (config.isEmpty) _fail('sync.errors.configuration');
      if (method == 'webdavProbe') {
        if (_usesNutstoreCleanup(config)) _fail('sync.lock.disabled');
        await _probe(config, epoch, checks);
        return {'ok': true};
      }
      if (method == 'webdavRead') return await _read(config, args, epoch);
      if (method == 'webdavLockHttp') return await _lockHttp(config, args, epoch);
      if (method == 'webdavPublish') return await _publish(config, args, epoch);
      if (method == 'webdavCleanup') return await _cleanup(config, args, epoch);
      if (method == 'webdavResumeMoves') return await _manageStorage(config, args, epoch, resume: true);
      if (method == 'webdavStorage') return await _manageStorage(config, args, epoch);
      if (method == 'webdavPublishTemplate') return await _publishTemplate(config, epoch);
      _fail('sync.errors.operation');
    } on PlatformException catch (error) {
      if (!compatibilityOnly) await _logFailure(method, error);
      if (method == 'webdavTest') {
        final details = error.details is Map ? Map<String, dynamic>.from(error.details as Map) : <String, dynamic>{};
        final key = const {'endpoint': 'directoryEndpoint', 'target': 'directoryTarget',
          'snapshots': 'snapshotDirectory', 'backups': 'backupDirectory', 'test': 'testDirectory'}[details['directory']];
        if (key != null) checks.add({'key': key, 'passed': false, 'failed': true,
          'statuses': [if (details['http_status'] is int) details['http_status']]});
        throw PlatformException(code: error.code, message: error.message, details: {...details, 'checks': checks});
      }
      rethrow;
    } catch (error) {
      if (!compatibilityOnly) await _logFailure(method, error);
      rethrow;
    } finally { _bootstrapRead = false; _busy = false; }
  }
}

class _HeadNotSent implements Exception {
  _HeadNotSent(this.code);
  final String code;
}

class _DavCommit {
  final int? sequence;
  final Map<String, dynamic> head;
  final _DavReply reply;
  const _DavCommit(this.sequence, this.head, this.reply);
}

class _DavEntry {
  _DavEntry(this.path, this.etag, this.modified);
  final String path, etag;
  final DateTime modified;
}

class _DavHistory {
  _DavHistory(this.etag, this.snapshot, this.head, this.published, this.important, this.retired);
  final String etag, snapshot;
  final Map<String, dynamic> head;
  final DateTime? published;
  final bool important, retired;
}

class _DavReply {
  _DavReply(this.status, this.body, this.headers, {this.digest, this.bytes});
  final int status;
  final Uint8List body;
  final HttpHeaders headers;
  final String? digest;
  final int? bytes;
}
