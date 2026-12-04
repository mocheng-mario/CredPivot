import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter/services.dart';

import 'agent_bridge.dart';
import 'app_ui.dart';

const googleDriveProvider = 'google_drive';

class GoogleDriveConnection {
  GoogleDriveConnection(this.token, this.expires, {this.refreshToken});

  String token;
  DateTime expires;
  String? refreshToken;
  String accountId = '';
  String email = '';
}

class _DriveReply {
  const _DriveReply(this.status, this.bytes, this.location, this.date);

  final int status;
  final Uint8List bytes;
  final String? location;
  final String? date;

  Map<String, dynamic> get object {
    try {
      return Map<String, dynamic>.from(jsonDecode(utf8.decode(bytes)) as Map);
    } catch (_) {
      throw GoogleDriveSync.error('sync.errors.format');
    }
  }
}

class _DriveVersion {
  const _DriveVersion(this.id, this.nextId, this.snapshotId, this.sequence, this.previousId, this.head, this.preservePrevious);

  final String id, nextId, snapshotId;
  final int sequence;
  final String? previousId;
  final Map<String, dynamic> head;
  final bool preservePrevious;
}

enum _SnapshotPrune { retained, skipped, deleted }

class GoogleDriveSync {
  GoogleDriveSync._();
  static final instance = GoogleDriveSync._();
  static const _channel = MethodChannel('credpivot/agent');
  static final _clientId = const String.fromEnvironment('CREDPIVOT_GOOGLE_DRIVE_CLIENT_ID').trim();
  static final _clientSecret = const String.fromEnvironment('CREDPIVOT_GOOGLE_DRIVE_CLIENT_SECRET').trim();
  static const _androidEnabled = bool.fromEnvironment('CREDPIVOT_GOOGLE_DRIVE_ANDROID_ENABLED');
  static const _scope = 'https://www.googleapis.com/auth/drive.file';
  static const _folderType = 'application/vnd.google-apps.folder';
  static const _maxSnapshot = 64 * 1024 * 1024;
  static const _maxVersion = 64 * 1024;
  static const retainedSnapshots = 5;
  static const _importantHistoryAge = Duration(days: 30);
  static const _legacyBackupKind = 'protected-snapshot-v1';
  static const _legacyBackupPrefix = 'protected-';
  static const _historyFolderKind = 'protected-history-v1';
  static const _fileFields = 'id,parents,mimeType,appProperties,ownedByMe,trashed';
  static const _snapshotFields = '$_fileFields,name,createdTime,sha256Checksum';
  static final _identifier = RegExp(r'^[a-zA-Z0-9_-]{1,128}$');
  static final _snapshotPath = RegExp(r'^snapshots/credpivot_[A-Za-z0-9_-]+\.ovb$');

  final _random = Random.secure();
  final _clients = <HttpClient>{};
  HttpServer? _callback;
  GoogleDriveConnection? _connection;
  String? _connectionLocation;
  _DriveVersion? _latest;
  String? _latestLocation;
  ({String location, int sequence, Map<String, _DriveVersion> deferred})? _prunedThrough;
  int _generation = 0;

  static bool get available => (Platform.isAndroid && _androidEnabled) || (Platform.isMacOS && _clientId.isNotEmpty);

  static PlatformException error(String key) => PlatformException(code: key, message: tr(key));

  Future<Map<String, dynamic>> _agent(Map<String, dynamic> request) async =>
      AgentBridge.payloadOf(await AgentBridge.request(request));

  Future<Map<String, dynamic>> activeSettings() async {
    final result = await _agent({'type': 'app_settings_get'});
    final settings = result['settings'] as Map;
    final drive = settings[googleDriveProvider];
    return drive is Map ? _present(Map<String, dynamic>.from(drive)) : {};
  }

  Map<String, dynamic> _present(Map<String, dynamic> config) => {
    ...config,
    'provider': googleDriveProvider,
    'root': 'https://drive.google.com/drive/folders/${config['folder_id']}',
    'writes_paused': false,
  };

  void cancel() {
    _generation++;
    for (final client in _clients) {
      client.close(force: true);
    }
    _clients.clear();
    unawaited(_callback?.close(force: true));
    _callback = null;
    _connection = null;
    _connectionLocation = null;
    _latest = null;
    _latestLocation = null;
  }

  void _check(int generation) {
    if (generation != _generation) throw error('sync.errors.locked');
  }

  String _id(Object? value) {
    if (value is! String || !_identifier.hasMatch(value)) throw error('sync.errors.format');
    return value;
  }

  String _randomString() =>
      base64UrlEncode(List<int>.generate(32, (_) => _random.nextInt(256))).replaceAll('=', '');

  Future<String> _hash(List<int> bytes) async => (await _channel.invokeMethod<String>(
      Platform.isAndroid ? 'androidSha256' : 'googleDriveSha256',
      bytes is Uint8List ? bytes : Uint8List.fromList(bytes)))!;

  Future<_DriveReply> _http(int generation, String method, Uri uri, {
    Map<String, String> headers = const {}, List<int>? bytes, int limit = 1024 * 1024,
  }) async {
    _check(generation);
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 20);
    _clients.add(client);
    const timeout = Duration(seconds: 60);
    try {
      final request = await client.openUrl(method, uri).timeout(timeout);
      request.followRedirects = false;
      headers.forEach((name, value) => request.headers.set(name, value));
      if (bytes != null) {
        request.contentLength = bytes.length;
        request.add(bytes);
      }
      final response = await request.close().timeout(timeout);
      final body = BytesBuilder(copy: false);
      await for (final chunk in response.timeout(timeout)) {
        if (body.length + chunk.length > limit) throw error('sync.errors.responseTooLarge');
        body.add(chunk);
      }
      _check(generation);
      return _DriveReply(response.statusCode, body.takeBytes(),
          response.headers.value('location'), response.headers.value(HttpHeaders.dateHeader));
    } on IOException {
      _check(generation);
      throw error('sync.errors.network');
    } on TimeoutException {
      _check(generation);
      throw error('sync.errors.network');
    } finally {
      client.close(force: true);
      _clients.remove(client);
    }
  }

  Future<GoogleDriveConnection> _exchange(int generation, Map<String, String> fields) async {
    final body = Uri(queryParameters: {
      'client_id': _clientId,
      if (_clientSecret.isNotEmpty) 'client_secret': _clientSecret,
      ...fields,
    }).query;
    final reply = await _http(generation, 'POST', Uri.https('oauth2.googleapis.com', '/token'),
        headers: {'content-type': 'application/x-www-form-urlencoded'}, bytes: utf8.encode(body));
    if (reply.status == 429) throw error('sync.errors.rateLimited');
    if (reply.status >= 500) throw error('sync.errors.server');
    if (reply.status != 200) throw error('sync.googleDrive.authorization');
    final response = reply.object;
    final token = response['access_token'], seconds = response['expires_in'];
    if (token is! String || token.isEmpty || seconds is! int || seconds < 1) {
      throw error('sync.googleDrive.authorization');
    }
    return GoogleDriveConnection(token, DateTime.now().add(Duration(seconds: max(0, seconds - 60))),
        refreshToken: response['refresh_token'] as String?);
  }

  Future<GoogleDriveConnection> _macAuthorize(int generation, String? email) async {
    if (_callback != null) throw error('sync.errors.busy');
    final verifier = _randomString(), state = _randomString();
    final digest = await _hash(utf8.encode(verifier));
    final challenge = base64UrlEncode([
      for (var i = 0; i < digest.length; i += 2) int.parse(digest.substring(i, i + 2), radix: 16),
    ]).replaceAll('=', '');
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final redirect = 'http://127.0.0.1:${server.port}/oauth/google-drive';
    _callback = server;
    final code = Completer<String?>();
    var received = false;
    final listener = server.listen((request) async {
      final params = request.uri.queryParameters;
      if (request.method != 'GET' || request.uri.path != '/oauth/google-drive' ||
          params['state'] != state || received) {
        request.response.statusCode = 400;
        await request.response.close();
        return;
      }
      received = true;
      request.response.headers.set('cache-control', 'no-store');
      request.response.headers.contentType = ContentType.text;
      request.response.write(tr('sync.googleDrive.returnToApp'));
      try { await request.response.close(); }
      finally {
        if (!code.isCompleted) code.complete(params['error'] == null ? params['code'] : null);
      }
    }, onDone: () {
      if (!code.isCompleted) code.complete(null);
    });
    String? authorizationCode;
    try {
      _check(generation);
      final url = Uri.https('accounts.google.com', '/o/oauth2/v2/auth', {
        'client_id': _clientId,
        'redirect_uri': redirect,
        'response_type': 'code',
        'scope': _scope,
        'state': state,
        'code_challenge': challenge,
        'code_challenge_method': 'S256',
        'access_type': 'offline',
        'prompt': 'consent select_account',
        if (email != null) 'login_hint': email,
      });
      await _channel.invokeMethod<void>('googleDriveOpenAuthorization', url.toString());
      authorizationCode = await code.future.timeout(const Duration(minutes: 3), onTimeout: () => null);
    } finally {
      await listener.cancel();
      await server.close(force: true);
      if (identical(_callback, server)) _callback = null;
    }
    _check(generation);
    if (authorizationCode == null || authorizationCode.isEmpty) throw error('sync.googleDrive.cancelled');
    final session = await _exchange(generation, {
      'grant_type': 'authorization_code', 'code': authorizationCode,
      'redirect_uri': redirect, 'code_verifier': verifier,
    });
    if (session.refreshToken?.isNotEmpty != true) throw error('sync.googleDrive.authorization');
    return session;
  }

  Future<String> _androidToken({String? email, bool interactive = false, String? expiredToken}) async {
    try {
      final result = await _channel.invokeMethod<String>('googleDriveAndroidAuthorize', {
        'email': email, 'interactive': interactive, 'expired_token': expiredToken,
      });
      if (result == null || result.isEmpty) throw error('sync.googleDrive.authorization');
      return result;
    } on PlatformException catch (problem) {
      throw error(problem.code);
    }
  }

  Future<GoogleDriveConnection> authorize({String? email}) async {
    if (!available) throw error('sync.googleDrive.buildConfig');
    final generation = _generation;
    final session = Platform.isAndroid
        ? GoogleDriveConnection(await _androidToken(email: email, interactive: true),
            DateTime.now().add(const Duration(minutes: 50)))
        : await _macAuthorize(generation, email);
    final reply = await _drive(generation, session, 'GET', '/drive/v3/about',
        query: {'fields': 'user(permissionId,emailAddress)'});
    _expect(reply, {200});
    final user = reply.object['user'];
    if (user is! Map || user['emailAddress'] is! String || (user['emailAddress'] as String).isEmpty) {
      throw error('sync.googleDrive.authorization');
    }
    session.accountId = _id(user['permissionId']);
    session.email = user['emailAddress'] as String;
    _check(generation);
    return session;
  }

  Future<_DriveReply> _drive(int generation, GoogleDriveConnection session, String method, String path, {
    Map<String, String> query = const {}, Map<String, String> headers = const {},
    String? contentType, List<int>? bytes, int limit = 1024 * 1024,
  }) async {
    final uri = Uri.https('www.googleapis.com', path, query);
    Future<_DriveReply> send() => _http(generation, method, uri, headers: {
      ...headers,
      'authorization': 'Bearer ${session.token}',
      if (contentType != null) 'content-type': contentType,
    }, bytes: bytes, limit: limit);

    if (session.token.isEmpty || !DateTime.now().isBefore(session.expires)) {
      await _renew(generation, session);
    }
    var response = await send();
    if (response.status == 401) {
      await _renew(generation, session, expired: true);
      response = await send();
    }
    return response;
  }

  Future<void> _renew(int generation, GoogleDriveConnection session, {bool expired = false}) async {
    if (!available) throw error('sync.googleDrive.buildConfig');
    if (Platform.isAndroid) {
      session.token = await _androidToken(email: session.email, expiredToken: expired ? session.token : null);
      session.expires = DateTime.now().add(const Duration(minutes: 50));
    } else {
      final refresh = session.refreshToken;
      if (refresh == null) throw error('sync.googleDrive.authorization');
      final renewed = await _exchange(generation, {'grant_type': 'refresh_token', 'refresh_token': refresh});
      session.token = renewed.token;
      session.expires = renewed.expires;
    }
    _check(generation);
  }

  void _expect(_DriveReply reply, Set<int> expected, {String failure = 'sync.errors.operation'}) {
    if (expected.contains(reply.status)) return;
    if (reply.status == 401) throw error('sync.googleDrive.authorization');
    if (reply.status == 403) {
      final details = reply.object['error'];
      final errors = details is Map ? details['errors'] : null;
      final reasons = errors is List ? errors.whereType<Map>().map((e) => e['reason']) : const [];
      if (reasons.any((reason) => reason == 'rateLimitExceeded' || reason == 'userRateLimitExceeded')) {
        throw error('sync.errors.rateLimited');
      }
      if (reasons.contains('storageQuotaExceeded')) throw error('sync.googleDrive.quota');
      throw error('sync.googleDrive.access');
    }
    if (reply.status == 429) throw error('sync.errors.rateLimited');
    if (reply.status >= 500) throw error('sync.errors.server');
    throw error(failure);
  }

  Future<List<Map<String, dynamic>>> folders(GoogleDriveConnection session) async {
    final generation = _generation;
    final folders = <Map<String, dynamic>>[];
    String? page;
    do {
      final reply = await _drive(generation, session, 'GET', '/drive/v3/files', query: {
        'spaces': 'drive',
        'q': "trashed = false and mimeType = '$_folderType' and appProperties has { key='credpivot' and value='vault-v1' }",
        'fields': 'nextPageToken,files(id,name,appProperties)',
        'pageSize': '100',
        if (page != null) 'pageToken': page,
      });
      _expect(reply, {200});
      final result = reply.object;
      for (final value in (result['files'] as List).whereType<Map>()) {
        final properties = value['appProperties'];
        if (properties is! Map || value['name'] is! String) throw error('sync.errors.format');
        folders.add(await _settings(session, _id(value['id']), _id(properties['root']), value['name'] as String));
      }
      page = result['nextPageToken'] as String?;
      _check(generation);
    } while (page != null);
    return folders;
  }

  Future<Map<String, dynamic>> _settings(GoogleDriveConnection session, String folder, String root, String label) async =>
    _present({
      'folder_id': folder, 'root_id': root, 'label': label,
      'account_id': session.accountId, 'account_email': session.email,
      'location': await _hash(utf8.encode('google-drive:${session.accountId}:$folder:$root')),
      'automatic': true, 'interval_seconds': 300,
    });

  Future<List<String>> _ids(int generation, GoogleDriveConnection session, int count) async {
    final reply = await _drive(generation, session, 'GET', '/drive/v3/files/generateIds',
        query: {'count': '$count', 'space': 'drive', 'type': 'files'});
    _expect(reply, {200});
    final ids = reply.object['ids'];
    if (ids is! List || ids.length != count) throw error('sync.errors.format');
    final values = ids.map(_id).toList();
    if (values.toSet().length != count) throw error('sync.errors.format');
    return values;
  }

  Future<Map<String, dynamic>> createFolder(GoogleDriveConnection session, String label) async {
    final generation = _generation;
    final ids = await _ids(generation, session, 2);
    final reply = await _drive(generation, session, 'POST', '/drive/v3/files',
        query: {'fields': 'id'}, contentType: 'application/json', bytes: utf8.encode(jsonEncode({
          'id': ids[0], 'name': label, 'mimeType': _folderType,
          'appProperties': {'credpivot': 'vault-v1', 'root': ids[1]},
        })));
    _expect(reply, {200, 201});
    if (reply.object['id'] != ids[0]) throw error('sync.errors.integrity');
    return _settings(session, ids[0], ids[1], label);
  }

  Future<void> _verifyFolder(int generation, GoogleDriveConnection session, Map<String, dynamic> config) async {
    final reply = await _drive(generation, session, 'GET', '/drive/v3/files/${_id(config['folder_id'])}',
        query: {'fields': 'id,mimeType,trashed,appProperties'});
    _expect(reply, {200}, failure: 'sync.googleDrive.folderMissing');
    final folder = reply.object;
    final props = folder['appProperties'];
    if (folder['id'] != config['folder_id'] || folder['trashed'] == true || folder['mimeType'] != _folderType ||
        props is! Map || props['credpivot'] != 'vault-v1' || props['root'] != config['root_id']) {
      throw error('sync.googleDrive.folderMissing');
    }
  }

  Future<GoogleDriveConnection> _configuredConnection(int generation, Map<String, dynamic> config,
      {bool compatibilityOnly = false}) async {
    if (_connectionLocation == config['location'] && _connection != null) return _connection!;
    String? refresh;
    if (Platform.isMacOS) {
      refresh = await _channel.invokeMethod<String>('googleDriveReadToken', {
        'location': config['location'],
        if (compatibilityOnly) 'compatibility_only': true,
      });
      if (refresh == null) throw error('sync.googleDrive.authorization');
    }
    _check(generation);
    final session = GoogleDriveConnection('', DateTime.fromMillisecondsSinceEpoch(0), refreshToken: refresh)
      ..accountId = config['account_id'] as String
      ..email = config['account_email'] as String;
    _connection = session;
    _connectionLocation = config['location'] as String;
    return session;
  }

  Future<void> _writeToken(Object? location, String? token) async {
    if (Platform.isMacOS) {
      await _channel.invokeMethod<void>('googleDriveWriteToken', {'location': location, 'token': token});
    }
  }

  Future<Map<String, dynamic>> _save(Map<String, dynamic> settings, Map<String, dynamic> values) async {
    final existing = values['location'] == settings['location'] && settings.isNotEmpty;
    final session = values['drive_connection'] as GoogleDriveConnection?;
    if (!existing && session == null) throw error('sync.googleDrive.authorization');
    if (session != null && (session.accountId != values['account_id'] || session.email != values['account_email'])) {
      throw error('sync.googleDrive.accountMismatch');
    }
    const configKeys = ['folder_id', 'root_id', 'account_id', 'account_email', 'label', 'location', 'automatic', 'interval_seconds'];
    final config = {for (final key in configKeys) key: values[key]};
    final generation = _generation;
    final previousToken = existing && session != null && Platform.isMacOS
        ? await _channel.invokeMethod<String>('googleDriveReadToken', {'location': config['location']})
        : null;
    if (session != null) await _writeToken(config['location'], session.refreshToken);
    try {
      _check(generation);
      await _agent({'type': 'sync_google_drive_configure', 'settings': config});
    } catch (_) {
      if (session != null) {
        try { await _writeToken(config['location'], previousToken); } catch (_) {}
      }
      rethrow;
    }
    if (session != null && generation == _generation) {
      _connection = session;
      _connectionLocation = config['location'] as String;
    }
    return _present(config);
  }

  Future<_DriveVersion?> _readVersion(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, String id) async {
    final reply = await _drive(generation, session, 'GET', '/drive/v3/files/$id',
        query: {'alt': 'media'}, limit: _maxVersion);
    if (reply.status == 404) return null;
    _expect(reply, {200}, failure: 'sync.errors.format');
    final value = reply.object;
    final sequence = value['sequence'];
    if (value['format'] != 'credpivot-drive-v1' || value['head'] is! Map<String, dynamic> ||
        value['folder_id'] != config['folder_id'] || value['root_id'] != config['root_id'] ||
        sequence is! int || sequence < 1 || sequence > 9007199254740991) {
      throw error('sync.errors.format');
    }
    final next = _id(value['next_id']), snapshot = _id(value['snapshot_id']);
    final head = value['head'] as Map<String, dynamic>;
    final previous = value['previous_id'] == null ? null : _id(value['previous_id']);
    final preservePrevious = value['preserve_previous'];
    if (next == id || snapshot == id || next == snapshot || previous == id ||
        (sequence == 1) != (id == config['root_id']) ||
        (sequence == 1) != (previous == null) || (sequence == 1) != (head['parent'] == null) ||
        (value.containsKey('preserve_previous') && preservePrevious is! bool) ||
        (preservePrevious == true && previous == null) ||
        head['revision'] is! String || head['mac'] is! String) {
      throw error('sync.errors.integrity');
    }
    return _DriveVersion(id, next, snapshot, sequence, previous, head, preservePrevious == true);
  }

  bool _linked(_DriveVersion prior, _DriveVersion next) => next.id == prior.nextId &&
      next.previousId == prior.id && next.sequence == prior.sequence + 1 &&
      next.head['parent'] == prior.head['revision'];

  String _versionName(int sequence, Object? revision) =>
      'version-${sequence.toString().padLeft(16, '0')}-$revision.json';

  Future<_DriveVersion?> _indexedTip(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config) async {
    final folder = _id(config['folder_id']);
    final reply = await _drive(generation, session, 'GET', '/drive/v3/files', query: {
      'q': "'$folder' in parents and trashed = false and appProperties has { key='credpivot' and value='version-v1' }",
      'fields': 'files(id,name)', 'orderBy': 'name desc', 'pageSize': '1',
    });
    _expect(reply, {200});
    final items = reply.object['files'];
    if (items is! List || items.isEmpty || items.first is! Map) return null;
    final item = items.first as Map;
    final candidate = await _readVersion(generation, session, config, _id(item['id']));
    if (candidate == null || item['name'] != _versionName(candidate.sequence, candidate.head['revision'])) return null;
    if (candidate.previousId != null) {
      final prior = await _readVersion(generation, session, config, candidate.previousId!);
      if (prior == null || !_linked(prior, candidate)) throw error('sync.errors.integrity');
    }
    return candidate;
  }

  Future<_DriveVersion?> _tip(int generation, GoogleDriveConnection session, Map<String, dynamic> config) async {
    final useCache = _latestLocation == config['location'];
    final prior = useCache ? _latest : null;
    var current = prior == null
        ? await _indexedTip(generation, session, config) ??
            await _readVersion(generation, session, config, _id(config['root_id']))
        : await _readVersion(generation, session, config, prior.id);
    if (prior != null && (current == null || current.nextId != prior.nextId ||
        current.snapshotId != prior.snapshotId || current.head['mac'] != prior.head['mac'] ||
        current.preservePrevious != prior.preservePrevious)) {
      throw error('sync.errors.integrity');
    }
    final seen = <String>{};
    while (current != null) {
      if (!seen.add(current.id) || seen.contains(current.nextId)) throw error('sync.errors.integrity');
      final next = await _readVersion(generation, session, config, current.nextId);
      if (next == null) break;
      if (!_linked(current, next)) throw error('sync.errors.integrity');
      current = next;
      _latest = current;
      _latestLocation = config['location'] as String;
    }
    _latest = current;
    _latestLocation = config['location'] as String;
    return current;
  }

  Future<Map<String, dynamic>> _read(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, Map<String, dynamic> args) async {
    await _verifyFolder(generation, session, config);
    final tip = await _tip(generation, session, config);
    if (tip == null) return {'empty': true, 'location': config['location']};
    if (args['etag'] == tip.id) return {'not_modified': true, 'location': config['location'], 'etag': tip.id};
    final snapshot = await _drive(generation, session, 'GET', '/drive/v3/files/${tip.snapshotId}',
        query: {'alt': 'media'}, limit: _maxSnapshot);
    if (snapshot.status == 404 && (await _tip(generation, session, config))?.id != tip.id) {
      throw error('sync.errors.remoteChanged');
    }
    _expect(snapshot, {200}, failure: 'sync.errors.integrity');
    if (await _hash(snapshot.bytes) != tip.head['sha256']) throw error('sync.errors.integrity');
    _check(generation);
    return {
      'location': config['location'], 'etag': tip.id, 'head': tip.head,
      'remote_ovb': base64Encode(snapshot.bytes),
    };
  }

  Future<_DriveReply> _create(int generation, GoogleDriveConnection session, Map<String, dynamic> metadata,
      Uint8List bytes, String type) async {
    if (bytes.length > 5 * 1000 * 1000) {
      final start = await _drive(generation, session, 'POST', '/upload/drive/v3/files',
          query: {'uploadType': 'resumable', 'fields': 'id,sha256Checksum'},
          headers: {'x-upload-content-type': type, 'x-upload-content-length': '${bytes.length}'},
          contentType: 'application/json', bytes: utf8.encode(jsonEncode(metadata)));
      if (start.status == 409) return start;
      _expect(start, {200}, failure: 'sync.errors.upload');
      final uri = Uri.tryParse(start.location ?? '');
      if (uri == null || uri.scheme != 'https' || uri.host != 'www.googleapis.com' ||
          uri.path != '/upload/drive/v3/files' || uri.hasPort || uri.userInfo.isNotEmpty ||
          uri.hasFragment || uri.queryParameters['upload_id']?.isNotEmpty != true) {
        throw error('sync.errors.format');
      }
      return _drive(generation, session, 'PUT', uri.path, query: uri.queryParameters,
          contentType: type, bytes: bytes);
    }
    final boundary = _randomString();
    final body = BytesBuilder(copy: false)
      ..add(utf8.encode('--$boundary\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${jsonEncode(metadata)}\r\n'))
      ..add(utf8.encode('--$boundary\r\nContent-Type: $type\r\n\r\n'))
      ..add(bytes)
      ..add(utf8.encode('\r\n--$boundary--\r\n'));
    return _drive(generation, session, 'POST', '/upload/drive/v3/files',
        query: {'uploadType': 'multipart', 'fields': 'id,sha256Checksum'}, contentType: 'multipart/related; boundary=$boundary',
        bytes: body.takeBytes());
  }

  bool _isLegacyBackup(Map<String, dynamic> file, String folder) {
    final name = file['name'], parents = file['parents'], properties = file['appProperties'];
    return name is String && name.startsWith(_legacyBackupPrefix) &&
        _snapshotPath.hasMatch('snapshots/${name.substring(_legacyBackupPrefix.length)}') &&
        parents is List && parents.contains(folder) &&
        file['mimeType'] == 'application/octet-stream' && file['trashed'] == false &&
        properties is Map && properties['credpivot'] == _legacyBackupKind;
  }

  Future<void> _verifySnapshot(int generation, GoogleDriveConnection session,
      String id, Object? expectedHash, Map<String, dynamic> file) async {
    if (file['id'] != id || expectedHash is! String) throw error('sync.errors.integrity');
    var checksum = file['sha256Checksum'];
    if (checksum == null) {
      final saved = await _drive(generation, session, 'GET', '/drive/v3/files/$id',
          query: {'alt': 'media'}, limit: _maxSnapshot);
      _expect(saved, {200}, failure: 'sync.errors.integrity');
      checksum = await _hash(saved.bytes);
    }
    if (checksum != expectedHash) throw error('sync.errors.integrity');
  }

  String? _parent(Map<String, dynamic> file) {
    final parents = file['parents'];
    return parents is List && parents.length == 1 ? _id(parents.single) : null;
  }

  bool _isHistoryFolder(Map<String, dynamic> file, String vaultFolder) {
    final properties = file['appProperties'];
    return file['mimeType'] == _folderType && file['trashed'] == false &&
        file['ownedByMe'] == true && _parent(file) == vaultFolder &&
        properties is Map && properties['credpivot'] == _historyFolderKind;
  }

  Future<bool> _checkHistoryFolder(int generation, GoogleDriveConnection session,
      String vaultFolder, String historyFolder) async {
    final reply = await _drive(generation, session, 'GET', '/drive/v3/files/$historyFolder',
        query: {'fields': _fileFields});
    if (reply.status == 404) return false;
    _expect(reply, {200});
    final file = reply.object;
    return file['id'] == historyFolder && _isHistoryFolder(file, vaultFolder);
  }

  Future<String> _findOrCreateHistoryFolder(int generation, GoogleDriveConnection session, String vaultFolder) async {
    String? page;
    do {
      final reply = await _drive(generation, session, 'GET', '/drive/v3/files', query: {
        'q': "'$vaultFolder' in parents and trashed = false and mimeType = '$_folderType' and "
            "appProperties has { key='credpivot' and value='$_historyFolderKind' }",
        'fields': 'nextPageToken,files($_fileFields)', 'pageSize': '100', 'orderBy': 'createdTime',
        if (page != null) 'pageToken': page,
      });
      _expect(reply, {200});
      final response = reply.object;
      final files = response['files'] ?? const [];
      if (files is! List) throw error('sync.errors.integrity');
      for (final file in files.whereType<Map<String, dynamic>>()) {
        if (_isHistoryFolder(file, vaultFolder)) return _id(file['id']);
      }
      page = response['nextPageToken'] as String?;
    } while (page != null);
    final reply = await _drive(generation, session, 'POST', '/drive/v3/files',
        query: {'fields': _fileFields, 'ignoreDefaultVisibility': 'true'},
        contentType: 'application/json', bytes: utf8.encode(jsonEncode({
          'name': 'CredPivot protected snapshots', 'mimeType': _folderType, 'parents': [vaultFolder],
          'appProperties': {'credpivot': _historyFolderKind},
        })));
    _expect(reply, {200, 201}, failure: 'sync.errors.upload');
    final file = reply.object;
    if (!_isHistoryFolder(file, vaultFolder)) throw error('sync.errors.integrity');
    return _id(file['id']);
  }

  Future<void> _protectPreviousSnapshot(int generation, GoogleDriveConnection session,
      String folder, _DriveVersion previous) async {
    final snapshot = previous.head['snapshot'];
    if (snapshot is! String || !_snapshotPath.hasMatch(snapshot)) throw error('sync.errors.integrity');
    final path = '/drive/v3/files/${previous.snapshotId}';
    final reply = await _drive(generation, session, 'GET', path, query: {'fields': _snapshotFields});
    _expect(reply, {200}, failure: 'sync.errors.integrity');
    final file = reply.object;
    final parent = _parent(file), properties = file['appProperties'];
    final protectedAt = _serverTime(reply.date);
    if (file['id'] != previous.snapshotId || parent == null || protectedAt == null ||
        file['ownedByMe'] != true || file['trashed'] != false ||
        file['name'] != snapshot.split('/').last || file['mimeType'] != 'application/octet-stream' ||
        properties is! Map || properties['credpivot'] != 'snapshot-v1' || properties['slot'] != previous.id) {
      throw error('sync.errors.integrity');
    }
    await _verifySnapshot(generation, session, previous.snapshotId, previous.head['sha256'], file);
    final String historyFolder;
    if (parent == folder) {
      historyFolder = await _findOrCreateHistoryFolder(generation, session, folder);
    } else {
      if (!await _checkHistoryFolder(generation, session, folder, parent)) throw error('sync.errors.integrity');
      historyFolder = parent;
    }
    final timestamp = protectedAt.toIso8601String();
    // 同一个 ID 仍可用于下载。旧版看到文件已离开同步根目录时会跳过清理。
    // 先移动再发布唯一后继。能在移动前清理该版本的客户端必定已提交了其他后继。
    final updated = await _drive(generation, session, 'PATCH', path,
        query: {'fields': _snapshotFields, if (parent != historyFolder) ...{
          'addParents': historyFolder, 'removeParents': parent,
        }},
        contentType: 'application/json', bytes: utf8.encode(jsonEncode({
          'appProperties': {'credpivot': 'snapshot-v1', 'slot': previous.id, 'protected_at': timestamp},
        })));
    _expect(updated, {200}, failure: 'sync.errors.upload');
    final moved = updated.object, movedProperties = moved['appProperties'];
    if (moved['id'] != previous.snapshotId || _parent(moved) != historyFolder ||
        moved['trashed'] != false || moved['ownedByMe'] != true ||
        moved['name'] != file['name'] || moved['mimeType'] != file['mimeType'] ||
        movedProperties is! Map || movedProperties['credpivot'] != 'snapshot-v1' ||
        movedProperties['slot'] != previous.id || movedProperties['protected_at'] != timestamp) {
      throw error('sync.errors.integrity');
    }
  }

  Future<Map<String, dynamic>> _publish(int generation, GoogleDriveConnection session, Map<String, dynamic> config,
      Map<String, dynamic> args) async {
    if (args['location'] != config['location']) throw error('sync.errors.configuration');
    final head = Map<String, dynamic>.from(args['head'] as Map);
    final resume = args['resume'] == true;
    final archive = resume ? null : base64Decode(args['ovb'] as String);
    if (archive != null && (archive.length > _maxSnapshot || await _hash(archive) != head['sha256'])) {
      throw error('sync.errors.integrity');
    }
    Future<bool> authorize([Map<String, String>? upload]) async {
      _check(generation);
      final approval = await _agent({'type': 'sync_publish_authorize', 'location': config['location'], 'head': head,
        if (upload != null) 'drive_upload': upload});
      _check(generation);
      return approval['preserve_previous'] == true;
    }
    Future<_DriveVersion?> currentVersion() async {
      await _verifyFolder(generation, session, config);
      return _tip(generation, session, config);
    }
    bool matchesBase(_DriveVersion? tip) => (resume || tip?.id == args['etag']) &&
        tip?.head['revision'] == head['parent'] &&
        (tip == null ? args['expected_head'] == null : _sameHead(tip.head, args['expected_head'] as Map?));

    await authorize();
    final current = await currentVersion();
    if (resume && current != null && _sameHead(current.head, head)) {
      // 提交结果曾丢失时，先确认入口指向的仍是待发布密文，再补本地确认。
      await _verifySnapshot(generation, session, current.snapshotId, head['sha256'], {'id': current.snapshotId});
      return {'published': true, 'etag': current.id};
    }
    if (!matchesBase(current)) {
      if (resume) return {'published': false};
      throw error('sync.errors.remoteChanged');
    }
    final slot = current?.nextId ?? _id(config['root_id']);
    final sequence = (current?.sequence ?? 0) + 1;
    final folder = _id(config['folder_id']);
    final name = (head['snapshot'] as String).split('/').last;
    Future<bool> verifyStaged(String id) async {
      final reply = await _drive(generation, session, 'GET', '/drive/v3/files/$id', query: {'fields': _snapshotFields});
      if (reply.status == 404) return false;
      _expect(reply, {200}, failure: 'sync.errors.integrity');
      final file = reply.object, properties = reply.object['appProperties'];
      if (_parent(file) != folder || file['ownedByMe'] != true || file['trashed'] != false ||
          file['name'] != name || file['mimeType'] != 'application/octet-stream' ||
          properties is! Map || properties['credpivot'] != 'snapshot-v1' || properties['slot'] != slot) {
        throw error('sync.errors.integrity');
      }
      await _verifySnapshot(generation, session, id, head['sha256'], file);
      return true;
    }

    final String snapshot, next;
    final saved = args['drive_upload'];
    if (resume && saved is Map) {
      if (saved['slot'] != slot) return {'published': false};
      snapshot = _id(saved['snapshot_id']);
      next = _id(saved['next_id']);
      if (!await verifyStaged(snapshot)) return {'published': false};
    } else if (resume) {
      // 升级前的待发布任务没有记录 ID，按唯一快照名及提交位置查找。
      String? verified;
      for (final file in await _storageFiles(generation, session, folder)) {
        final properties = file['appProperties'];
        if (_parent(file) != folder || file['name'] != name || properties is! Map ||
            properties['credpivot'] != 'snapshot-v1' || properties['slot'] != slot) continue;
        final id = _id(file['id']);
        if (await verifyStaged(id)) { verified = id; break; }
      }
      if (verified == null) return {'published': false};
      snapshot = verified;
      next = (await _ids(generation, session, 1)).single;
    } else {
      final ids = await _ids(generation, session, 2);
      snapshot = ids[0];
      next = ids[1];
    }
    final record = {
      'format': 'credpivot-drive-v1', 'head': head, 'snapshot_id': snapshot, 'next_id': next,
      'sequence': sequence, 'previous_id': current?.id, 'folder_id': folder, 'root_id': config['root_id'],
    };
    final recordBytes = Uint8List.fromList(utf8.encode(jsonEncode(record)));
    await _checkStorage(generation, session, folder, args['storage_limit_bytes'], (archive?.length ?? 0) + recordBytes.length);
    if (!matchesBase(await currentVersion())) throw error('sync.errors.remoteChanged');

    final preservePrevious = await authorize({
      'slot': slot, 'snapshot_id': snapshot, 'next_id': next,
    });
    final protectedVersion = preservePrevious ? current : null;
    if (protectedVersion != null) {
      await _protectPreviousSnapshot(generation, session, folder, protectedVersion);
      await authorize();
    }
    if (archive != null) {
      final uploaded = await _create(generation, session, {
        'id': snapshot, 'name': name, 'parents': [folder],
        'appProperties': {'credpivot': 'snapshot-v1', 'slot': slot},
      }, archive, 'application/octet-stream');
      if (uploaded.status == 409) {
        if (!await verifyStaged(snapshot)) throw error('sync.errors.integrity');
      } else {
        _expect(uploaded, {200, 201}, failure: 'sync.errors.upload');
        await _verifySnapshot(generation, session, snapshot, head['sha256'], uploaded.object);
      }
    }
    Future<_DriveReply> commitVersion() async {
      if (await authorize() && current != null && protectedVersion == null) {
        throw error('sync.errors.remoteChanged');
      }
      // 每个已发布版本只允许创建一个使用该 ID 的后继。
      final reply = await _create(generation, session, {
        'id': slot, 'name': _versionName(sequence, head['revision']), 'parents': [folder],
        'appProperties': {'credpivot': 'version-v1'},
      }, recordBytes, 'application/json');
      _expect(reply, {200, 201, 409}, failure: 'sync.errors.upload');
      return reply;
    }

    Future<void> discardUnpublishedSnapshot() async {
      try {
        final winner = await _readVersion(generation, session, config, slot);
        if (winner == null || winner.snapshotId == snapshot || winner.head['snapshot'] == head['snapshot']) return;
        await authorize();
        await _drive(generation, session, 'DELETE', '/drive/v3/files/$snapshot');
      } catch (_) { /* 保留发布错误，无法确认归属时由后续清理处理。 */ }
    }

    final _DriveReply committed;
    try {
      committed = await commitVersion();
    } on PlatformException catch (problem) {
      // 容量不足或结果未知时保留同一密文，由下次续传提交。
      if (problem.code == 'sync.errors.remoteChanged') await discardUnpublishedSnapshot();
      rethrow;
    }
    if (committed.status != 409 && committed.object['id'] != slot) throw error('sync.errors.integrity');
    final visible = await _readVersion(generation, session, config, slot);
    if (committed.status == 409 && visible?.snapshotId != snapshot) {
      await discardUnpublishedSnapshot();
      throw error('sync.errors.remoteChanged');
    }
    if (visible == null || !_sameHead(visible.head, head) || visible.snapshotId != snapshot ||
        visible.nextId != next || visible.previousId != current?.id || visible.sequence != sequence) {
      throw error('sync.errors.integrity');
    }
    _latest = visible;
    _latestLocation = config['location'] as String;
    return {'published': true, 'etag': slot,
      if (protectedVersion != null)
        'remote_backup_path': 'https://drive.google.com/file/d/${protectedVersion.snapshotId}/view'};
  }

  bool _sameHead(Map? actual, Map? expected) {
    if (actual == null || expected == null) return actual == expected;
    return actual.length == expected.length && expected.entries.every((entry) =>
        actual.containsKey(entry.key) && actual[entry.key] == entry.value);
  }

  Future<List<Map<String, dynamic>>> _storageFiles(int generation, GoogleDriveConnection session, String folder) async {
    final folders = [folder], files = <Map<String, dynamic>>[], ids = <String>{};
    for (var index = 0; index < folders.length; index++) {
      final parent = folders[index], pages = <String>{};
      String? page;
      do {
        final reply = await _drive(generation, session, 'GET', '/drive/v3/files', query: {
          'q': "'$parent' in parents and trashed = false and ("
              "appProperties has { key='credpivot' and value='snapshot-v1' } or "
              "appProperties has { key='credpivot' and value='version-v1' } or "
              "appProperties has { key='credpivot' and value='$_legacyBackupKind' } or "
              "appProperties has { key='credpivot' and value='$_historyFolderKind' })",
          'fields': 'nextPageToken,incompleteSearch,files($_snapshotFields,modifiedTime,size,quotaBytesUsed,capabilities(canDelete))',
          'pageSize': '100',
          if (page != null) 'pageToken': page,
        });
        _expect(reply, {200}, failure: 'sync.cleanup.incomplete');
        final body = reply.object, listed = body['files'];
        if (body['incompleteSearch'] == true || (listed != null && listed is! List)) {
          throw error('sync.cleanup.incomplete');
        }
        for (final item in (listed as List? ?? const [])) {
          if (item is! Map<String, dynamic> || _parent(item) != parent ||
              item['trashed'] != false || !ids.add(_id(item['id']))) throw error('sync.cleanup.incomplete');
          files.add(item);
          if (index == 0 && _isHistoryFolder(item, folder)) folders.add(_id(item['id']));
        }
        page = body['nextPageToken'] as String?;
        if (page != null && !pages.add(page)) throw error('sync.cleanup.incomplete');
      } while (page != null);
    }
    return files;
  }

  int? _storageBytes(Map<String, dynamic> file) {
    if (file['mimeType'] == _folderType) return 0;
    final size = int.tryParse((file['quotaBytesUsed'] ?? file['size']).toString());
    return size != null && size >= 0 ? size : null;
  }

  Future<void> _checkStorage(int generation, GoogleDriveConnection session, String folder, Object? limit, int bytes) async {
    if (limit is int) {
      if (bytes > limit) throw error('sync.storage.limitReached');
      var remaining = limit - bytes;
      for (final file in await _storageFiles(generation, session, folder)) {
        final used = _storageBytes(file);
        if (used == null) throw error('sync.storage.usageUnknown');
        remaining -= used;
        if (remaining < 0) throw error('sync.storage.limitReached');
      }
    }
    final reply = await _drive(generation, session, 'GET', '/drive/v3/about', query: {'fields': 'storageQuota(limit,usage)'});
    if ({400, 404, 405, 501}.contains(reply.status)) return;
    if (reply.status == 403) {
      try { _expect(reply, {200}); }
      on PlatformException catch (e) { if (e.code == 'sync.googleDrive.access') return; rethrow; }
    }
    _expect(reply, {200});
    final quota = reply.object['storageQuota'];
    if (quota is Map) {
      final total = int.tryParse(quota['limit'].toString()), used = int.tryParse(quota['usage'].toString());
      if (total != null && used != null && total >= 0 && used >= 0 && bytes > total - used) {
        throw error('sync.storage.providerFull');
      }
    }
  }

  Future<void> _verifyStorageVersion(int generation, GoogleDriveConnection session, Object? location,
      _DriveVersion version, {bool current = false}) async {
    final file = await _drive(generation, session, 'GET', '/drive/v3/files/${version.snapshotId}',
        query: {'fields': _snapshotFields});
    _expect(file, {200}, failure: 'sync.errors.integrity');
    final metadata = file.object;
    if (metadata['id'] != version.snapshotId || metadata['mimeType'] != 'application/octet-stream' ||
        metadata['trashed'] != false || version.head['snapshot'] != 'snapshots/${metadata['name']}') {
      throw error('sync.errors.integrity');
    }
    final snapshot = await _drive(generation, session, 'GET', '/drive/v3/files/${version.snapshotId}',
        query: {'alt': 'media'}, limit: _maxSnapshot);
    _expect(snapshot, {200}, failure: 'sync.errors.integrity');
    await _agent({'type': 'sync_check_compatibility', 'location': location,
      'head': version.head, 'remote_ovb': base64Encode(snapshot.bytes), if (current) 'current': true});
    _check(generation);
  }

  Future<Map<String, dynamic>> _manageStorage(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, Map<String, dynamic> args) async {
    final location = config['location'], folder = _id(config['folder_id']);
    if (args['location'] != location) throw error('sync.cleanup.changed');
    final selected = Map<String, dynamic>.from(args['selected'] as Map? ?? {});
    final status = await _agent({'type': 'sync_status'});
    final canDelete = status['connected'] == true && status['location'] == location && args['allow_delete'] == true;
    if (selected.isNotEmpty) {
      if (!canDelete) throw error('sync.cleanup.changed');
      await _agent({'type': 'sync_control_authorize'});
      _check(generation);
    }
    await _verifyFolder(generation, session, config);
    final tip = await _tip(generation, session, config);
    var verifiedTip = false;
    if (tip != null && canDelete) {
      try {
        await _verifyStorageVersion(generation, session, location, tip, current: true);
        verifiedTip = true;
      } on AgentException {
        if (selected.isNotEmpty) rethrow;
      } on PlatformException catch (problem) {
        if (selected.isNotEmpty || problem.code != 'sync.errors.integrity') rethrow;
      }
    }
    if (selected.isNotEmpty && !verifiedTip) throw error('sync.cleanup.changed');
    final files = await _storageFiles(generation, session, folder);
    final byId = {for (final file in files) _id(file['id']): file};
    final slots = <String>{};
    for (final file in files) {
      final properties = file['appProperties'];
      final slot = properties is Map ? properties['slot'] : null;
      if (slot is String && _identifier.hasMatch(slot) && slot != tip?.nextId && slot != config['root_id']) slots.add(slot);
    }
    final versions = <String, ({_DriveVersion version, bool important})>{};
    String? recovery;
    _DriveVersion? successor;
    for (var version = tip; version != null;) {
      final file = byId[version.snapshotId];
      if (successor != null && recovery == null && file != null &&
          version.head['snapshot'] == 'snapshots/${file['name']}' && file['ownedByMe'] == true &&
          file['mimeType'] == 'application/octet-stream' &&
          (file['sha256Checksum'] == null || file['sha256Checksum'] == version.head['sha256'])) {
        recovery = version.snapshotId;
      }
      versions[version.id] = (version: version, important: successor?.preservePrevious == true);
      slots.remove(version.id);
      if ((slots.isEmpty && recovery != null) || version.previousId == null) break;
      final prior = await _readVersion(generation, session, config, version.previousId!);
      if (prior == null || !_linked(prior, version)) throw error('sync.cleanup.incomplete');
      successor = version;
      version = prior;
    }
    final date = await _drive(generation, session, 'GET', '/drive/v3/files/$folder', query: {'fields': 'id'});
    _expect(date, {200});
    final rows = <Map<String, dynamic>>[];
    final knownSnapshot = (status['known_head'] as Map?)?['snapshot'];
    final deletable = <String, ({Map<String, dynamic> row, _DriveVersion version, bool important, bool orphan})>{};
    for (final file in files) {
      final id = _id(file['id']), properties = file['appProperties'] as Map? ?? const {};
      final marker = properties['credpivot'], slot = properties['slot'];
      final match = versions[slot];
      final version = match?.version;
      final name = file['name'];
      final parent = _parent(file);
      final genuineSnapshot = marker == 'snapshot-v1' && name is String &&
          _snapshotPath.hasMatch('snapshots/$name') && file['mimeType'] == 'application/octet-stream';
      var role = 'unknown', eligible = false, suggested = false;
      var orphan = false;
      if (id == tip?.snapshotId) {
        role = 'current';
      } else if (genuineSnapshot && 'snapshots/$name' == knownSnapshot) {
        role = 'recovery';
      } else if (marker == 'version-v1') {
        role = 'version';
      } else if (_isHistoryFolder(file, folder)) {
        role = 'protectedFolder';
      } else if (_isLegacyBackup(file, folder)) {
        // 旧格式副本没有可认证的版本记录，仅由既有轮换策略处理。
        role = _importantHistoryExpired(file['createdTime'], date.date) ? 'history' : 'protected';
      } else if (genuineSnapshot && version?.snapshotId == id && version?.head['snapshot'] == 'snapshots/$name') {
        final published = version!;
        final protected = parent == folder
            ? match!.important && !_importantHistoryExpired(file['createdTime'], date.date)
            : !_importantHistoryExpired(properties['protected_at'], date.date);
        final checksum = file['sha256Checksum'];
        final verified = checksum == null || checksum == published.head['sha256'];
        role = !verified ? 'unknown' : protected ? 'protected' : id == recovery ? 'recovery' : 'history';
        eligible = id != recovery && !protected && verified;
        suggested = eligible && tip!.sequence - published.sequence >= retainedSnapshots;
      } else if (genuineSnapshot && parent == folder && version != null && version.snapshotId != id) {
        final winner = byId[version.snapshotId];
        // 若文件名仍被已签名入口引用，不能仅因记录中的 Drive ID 不符就当成孤立文件。
        orphan = version.head['snapshot'] != 'snapshots/$name' &&
            winner != null && version.head['snapshot'] == 'snapshots/${winner['name']}' &&
            winner['sha256Checksum'] == version.head['sha256'];
        role = orphan ? 'orphan' : 'pending';
        eligible = suggested = orphan;
      } else if (genuineSnapshot) {
        role = 'pending';
      }
      final removable = verifiedTip && eligible && version != null && file['ownedByMe'] == true &&
          (file['capabilities'] as Map?)?['canDelete'] == true;
      final dateText = file['createdTime']?.toString() ?? '';
      final token = '${file['modifiedTime'] ?? ''}:${file['sha256Checksum'] ?? ''}:${parent ?? ''}:$role';
      final row = <String, dynamic>{'id': id, 'name': name ?? id, 'role': role,
        'bytes': _storageBytes(file), 'time_ms': DateTime.tryParse(dateText)?.millisecondsSinceEpoch,
        'deletable': removable, 'suggested': removable && suggested, 'token': token};
      rows.add(row);
      if (removable) deletable[id] = (row: row, version: version, important: match?.important == true, orphan: orphan);
    }
    if (selected.isEmpty) return {'files': rows, 'unverified': canDelete && !verifiedTip && rows.isNotEmpty};
    if (selected.entries.any((item) => item.value is! String || deletable[item.key]?.row['token'] != item.value)) {
      throw error('sync.cleanup.changed');
    }
    Future<void> checkTip() async {
      _check(generation);
      final current = await _tip(generation, session, config);
      if (tip == null || current == null || current.id != tip.id || current.snapshotId != tip.snapshotId ||
          current.nextId != tip.nextId || !_sameHead(current.head, tip.head)) throw error('sync.cleanup.changed');
    }
    bool sameVersion(_DriveVersion? fresh, _DriveVersion version) => fresh != null &&
        fresh.snapshotId == version.snapshotId && fresh.nextId == version.nextId &&
        fresh.previousId == version.previousId && fresh.sequence == version.sequence &&
        fresh.preservePrevious == version.preservePrevious && _sameHead(fresh.head, version.head);
    final verifiedVersions = <String>{if (tip != null) tip.id};
    for (final id in selected.keys) {
      final version = deletable[id]!.version;
      final fresh = await _readVersion(generation, session, config, version.id);
      if (!sameVersion(fresh, version)) throw error('sync.cleanup.changed');
      if (verifiedVersions.add(version.id)) await _verifyStorageVersion(generation, session, location, version);
    }
    var deleted = 0;
    // 同批选择孤立文件和占据其提交位置的历史快照时，先回收孤立文件。
    final deletionOrder = [...selected.keys.where((id) => deletable[id]!.orphan),
      ...selected.keys.where((id) => !deletable[id]!.orphan)];
    for (final id in deletionOrder) {
      final item = deletable[id]!;
      if (!item.orphan) {
        final result = await _deleteOldSnapshot(generation, session, folder, item.version,
            important: item.important, beforeDelete: checkTip);
        if (result != _SnapshotPrune.deleted) throw error('sync.cleanup.changed');
      } else {
        await checkTip();
        if (!sameVersion(await _readVersion(generation, session, config, item.version.id), item.version)) {
          throw error('sync.cleanup.changed');
        }
        final path = '/drive/v3/files/$id';
        final reply = await _drive(generation, session, 'GET', path, query: {'fields': '$_snapshotFields,modifiedTime'});
        _expect(reply, {200}, failure: 'sync.cleanup.changed');
        final original = byId[id]!, observed = reply.object;
        if (observed['id'] != id || observed['ownedByMe'] != true || observed['trashed'] != false ||
            observed['name'] != original['name'] || observed['mimeType'] != original['mimeType'] ||
            _parent(observed) != folder || observed['modifiedTime'] != original['modifiedTime'] ||
            observed['sha256Checksum'] != original['sha256Checksum'] ||
            !_sameHead(observed['appProperties'] as Map?, original['appProperties'] as Map?)) {
          throw error('sync.cleanup.changed');
        }
        final removed = await _drive(generation, session, 'DELETE', path);
        _expect(removed, {200, 204}, failure: 'sync.cleanup.changed');
      }
      deleted++;
    }
    return {'deleted': deleted};
  }

  Future<Map<String, dynamic>> _cleanup(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, Map<String, dynamic> args) async {
    final location = config['location'] as String;
    final head = args['head'];
    if (args['location'] != location || head is! Map) throw error('sync.cleanup.changed');
    await _verifyFolder(generation, session, config);
    final tip = await _tip(generation, session, config);
    if (tip == null || tip.id != args['etag'] || !_sameHead(tip.head, head)) {
      throw error('sync.cleanup.changed');
    }
    await _prunePublishedSnapshots(generation, session, config, tip);
    await _cleanupUnpublishedSnapshots(generation, session, config, tip);
    await _cleanupLegacyBackups(generation, session, _id(config['folder_id']));
    return {'completed': true};
  }

  Future<void> _prunePublishedSnapshots(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, _DriveVersion tip) async {
    final location = config['location'] as String;
    final limit = tip.sequence - retainedSnapshots;
    final previousCleanup = _prunedThrough;
    final cached = previousCleanup?.location == location ? previousCleanup : null;
    final prunedThrough = cached?.sequence ?? 0;
    final deferred = <String, _DriveVersion>{...?cached?.deferred};
    final retained = <String>{};
    final folder = _id(config['folder_id']);
    if (limit > prunedThrough) {
      _DriveVersion version = tip;
      var important = false;
      while (version.sequence > prunedThrough) {
        if (version.sequence > limit) {
          retained.add(version.snapshotId);
        } else if (!retained.contains(version.snapshotId)) {
          final result = await _deleteOldSnapshot(generation, session, folder, version, important: important);
          if (result == _SnapshotPrune.retained) {
            retained.add(version.snapshotId);
            deferred[version.snapshotId] = version;
          }
        }
        final previousId = version.previousId;
        if (previousId == null) break;
        final previous = await _readVersion(generation, session, config, previousId);
        if (previous == null || !_linked(previous, version)) throw error('sync.cleanup.incomplete');
        important = version.preservePrevious;
        version = previous;
      }
    }
    // 重查被保护的快照，到期后清理，无须重新遍历已处理的版本。
    for (final version in deferred.values.toList()) {
      if (version.sequence > limit || retained.contains(version.snapshotId)) continue;
      final result = await _deleteOldSnapshot(generation, session, folder, version, important: true);
      if (result != _SnapshotPrune.retained) deferred.remove(version.snapshotId);
    }
    _prunedThrough = (location: location, sequence: max(prunedThrough, limit), deferred: deferred);
  }

  DateTime? _serverTime(String? responseDate) {
    if (responseDate == null) return null;
    try {
      return HttpDate.parse(responseDate);
    } catch (_) {
      return null;
    }
  }

  bool _importantHistoryExpired(Object? value, String? responseDate) {
    final from = value is String ? DateTime.tryParse(value) : null;
    final now = _serverTime(responseDate);
    return from != null && now != null && from.isBefore(now.subtract(_importantHistoryAge));
  }

  Future<void> _cleanupLegacyBackups(int generation, GoogleDriveConnection session, String folder) async {
    final expired = <String>{};
    String? page;
    do {
      final reply = await _drive(generation, session, 'GET', '/drive/v3/files', query: {
        'q': "'$folder' in parents and trashed = false and appProperties has { key='credpivot' and value='$_legacyBackupKind' }",
        'fields': 'nextPageToken,files(id,ownedByMe,createdTime)', 'pageSize': '100',
        if (page != null) 'pageToken': page,
      });
      _expect(reply, {200}, failure: 'sync.cleanup.incomplete');
      final result = reply.object;
      final files = result['files'] ?? const [];
      if (files is! List) throw error('sync.cleanup.incomplete');
      for (final file in files.whereType<Map>()) {
        if (file['ownedByMe'] == true && _importantHistoryExpired(file['createdTime'], reply.date)) {
          expired.add(_id(file['id']));
        }
      }
      page = result['nextPageToken'] as String?;
    } while (page != null);
    // 分页完成后再清理，删除前重查归属、目录、标记和服务器时间。
    for (final id in expired) {
      final path = '/drive/v3/files/$id';
      final reply = await _drive(generation, session, 'GET', path, query: {'fields': _snapshotFields});
      if (reply.status == 404) continue;
      _expect(reply, {200}, failure: 'sync.cleanup.incomplete');
      final file = reply.object;
      if (file['id'] != id || file['ownedByMe'] != true || !_isLegacyBackup(file, folder) ||
          !_importantHistoryExpired(file['createdTime'], reply.date)) continue;
      final removed = await _drive(generation, session, 'DELETE', path);
      _expect(removed, {200, 204, 404}, failure: 'sync.cleanup.incomplete');
    }
  }

  Future<void> _cleanupUnpublishedSnapshots(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, _DriveVersion tip) async {
    final folder = _id(config['folder_id']);
    final versions = <String, _DriveVersion?>{tip.id: tip};
    final orphanIds = <String>{};
    String? page;
    do {
      final reply = await _drive(generation, session, 'GET', '/drive/v3/files', query: {
        'q': "'$folder' in parents and trashed = false and appProperties has { key='credpivot' and value='snapshot-v1' }",
        'fields': 'nextPageToken,files(id,name,mimeType,ownedByMe,appProperties)',
        'pageSize': '100',
        if (page != null) 'pageToken': page,
      });
      _expect(reply, {200}, failure: 'sync.cleanup.incomplete');
      final result = reply.object;
      final files = result['files'] ?? const [];
      if (files is! List) throw error('sync.cleanup.incomplete');
      for (final file in files.whereType<Map>()) {
        final properties = file['appProperties'], name = file['name'];
        if (file['ownedByMe'] != true || file['mimeType'] != 'application/octet-stream' ||
            name is! String || !_snapshotPath.hasMatch('snapshots/$name') ||
            properties is! Map || properties['credpivot'] != 'snapshot-v1') continue;
        final id = _id(file['id']), slot = _id(properties['slot']);
        if (!versions.containsKey(slot)) {
          versions[slot] = await _readVersion(generation, session, config, slot);
        }
        // 空位置可能仍有发布进行中。只有另一份快照已占据该位置时，才能回收本次上传。
        final published = versions[slot];
        if (published != null && published.sequence <= tip.sequence && published.snapshotId != id) {
          orphanIds.add(id);
        }
      }
      page = result['nextPageToken'] as String?;
    } while (page != null);
    for (final id in orphanIds) {
      final removed = await _drive(generation, session, 'DELETE', '/drive/v3/files/$id');
      _expect(removed, {200, 204, 404}, failure: 'sync.cleanup.incomplete');
    }
  }

  Future<_SnapshotPrune> _deleteOldSnapshot(int generation, GoogleDriveConnection session,
      String folder, _DriveVersion version, {required bool important, Future<void> Function()? beforeDelete}) async {
    final snapshot = version.head['snapshot'];
    if (snapshot is! String || !_snapshotPath.hasMatch(snapshot)) throw error('sync.cleanup.incomplete');
    final path = '/drive/v3/files/${version.snapshotId}';
    final reply = await _drive(generation, session, 'GET', path, query: {'fields': _snapshotFields});
    if (reply.status == 404) return _SnapshotPrune.skipped;
    _expect(reply, {200}, failure: 'sync.cleanup.incomplete');
    final file = reply.object;
    final parent = _parent(file);
    if (file['id'] != version.snapshotId || file['ownedByMe'] != true || file['trashed'] != false || parent == null) return _SnapshotPrune.skipped;
    if (parent == folder) {
      if (important && !_importantHistoryExpired(file['createdTime'], reply.date)) return _SnapshotPrune.retained;
    } else {
      final properties = file['appProperties'];
      // 已移出的文件只在确认位于本保险库的保护子目录时纳入清理。
      if (properties is! Map || properties['credpivot'] != 'snapshot-v1' || properties['slot'] != version.id ||
          !await _checkHistoryFolder(generation, session, folder, parent)) return _SnapshotPrune.skipped;
      if (!_importantHistoryExpired(properties['protected_at'], reply.date)) return _SnapshotPrune.retained;
    }
    if (file['name'] != snapshot.split('/').last || file['mimeType'] != 'application/octet-stream') {
      throw error('sync.cleanup.incomplete');
    }
    var checksum = file['sha256Checksum'];
    if (checksum == null) {
      final content = await _drive(generation, session, 'GET', path,
          query: {'alt': 'media'}, limit: _maxSnapshot);
      if (content.status == 404) return _SnapshotPrune.skipped;
      _expect(content, {200}, failure: 'sync.cleanup.incomplete');
      checksum = await _hash(content.bytes);
    }
    if (checksum != version.head['sha256']) throw error('sync.cleanup.incomplete');
    await beforeDelete?.call();
    final removed = await _drive(generation, session, 'DELETE', path);
    _expect(removed, {200, 204, 404}, failure: 'sync.cleanup.incomplete');
    return _SnapshotPrune.deleted;
  }

  Future<Map<String, dynamic>> invoke(String method, Map<String, dynamic> settings,
      [Map<String, dynamic>? arguments]) async {
    final args = arguments ?? <String, dynamic>{};
    final generation = _generation;
    if (method == 'webdavSave') return _save(settings, args);
    if (method == 'webdavRemove') {
      await _agent({'type': 'sync_google_drive_configure', 'settings': null});
      _prunedThrough = null;
      try { await _writeToken(settings['location'], null); } finally { cancel(); }
      return {'removed': true};
    }
    if (method == 'webdavBootstrapTemplate') return {};
    final bootstrap = method == 'webdavBootstrapRead';
    final config = bootstrap ? args : settings;
    final compatibilityOnly = method == 'webdavRead' && args['compatibility_only'] == true;
    if (compatibilityOnly) {
      await _agent({'type': 'sync_compatibility_access', 'location': config['location']});
      _check(generation);
    }
    final session = bootstrap ? args['drive_connection'] as GoogleDriveConnection
        : await _configuredConnection(generation, config, compatibilityOnly: compatibilityOnly);
    if (bootstrap) {
      final state = await _agent({'type': 'status'});
      if (state['vault_exists'] != false || state['unlocked'] == true) throw error('sync.bootstrap.existing');
    }
    switch (method) {
      case 'webdavBootstrapRead':
      case 'webdavRead':
        return _read(generation, session, config, args);
      case 'webdavProbe':
        await _verifyFolder(generation, session, config);
        return {'ok': true};
      case 'webdavPublish':
        return _publish(generation, session, config, args);
      case 'webdavCleanup':
        return _cleanup(generation, session, config, args);
      case 'webdavStorage':
        return _manageStorage(generation, session, config, args);
      default:
        throw error('sync.errors.operation');
    }
  }
}
