import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show debugPrint, kDebugMode;
import 'package:flutter/services.dart';

import 'agent_bridge.dart';
import 'sync_ciphertext.dart';
import 'app_ui.dart';

const googleDriveProvider = 'google_drive';

class GoogleDriveConnection {
  GoogleDriveConnection(this.token, this.expires, {required this.authAttempt, this.refreshToken});

  final int authAttempt;
  String token;
  DateTime expires;
  String? refreshToken;
  String accountId = '';
  String email = '';
  int? _publicationProbeGeneration;
}

class _DriveReply {
  const _DriveReply(this.status, this.bytes, this.location, this.date, {this.digest, this.transferredBytes});

  final int status;
  final Uint8List bytes;
  final String? location;
  final String? date;
  final String? digest;
  final int? transferredBytes;

  Map<String, dynamic> get object {
    try {
      return Map<String, dynamic>.from(jsonDecode(utf8.decode(bytes)) as Map);
    } catch (_) {
      throw GoogleDriveSync.error('sync.errors.format');
    }
  }
}

class _DriveVersion {
  const _DriveVersion(this.id, this.nextId, this.snapshotId, this.metadataId, this.sequence,
      this.previousId, this.head, this.preservePrevious, this.previousCommitBytes, this.bytes);

  final String id, nextId, snapshotId;
  final String? metadataId;
  final int sequence, previousCommitBytes, bytes;
  final String? previousId;
  final Map<String, dynamic> head;
  final bool preservePrevious;
  int get historyBytes => sequence == 1 ? 0 : previousCommitBytes + bytes;
}

enum _SnapshotPrune { retained, skipped, deleted }

enum GoogleDriveProbeResult { reuseRejected, reuseAllowed, inconclusive }

class GoogleDriveSync {
  // Scoped to this cleanup invocation, never global across concurrent auth/UI work.
  static final Object _cleanupScope = Object();
  static String cleanupRole(String method, Uri uri, int limit) {
    if (uri.host == 'oauth2.googleapis.com') return 'auth';
    if (method == 'DELETE') return 'delete';
    if (method != 'GET' && method != 'HEAD') return 'write';
    if (uri.path == '/drive/v3/files') return 'listing';
    // Version/commit objects also use alt=media. Only the established full OVB lane is a snapshot.
    if (uri.queryParameters['alt'] == 'media' && limit == _maxSnapshot) return 'snapshot';
    return 'metadata';
  }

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
  static const _commitFolderKind = 'commit-folder-v1';
  static const _backupFolderKind = 'backup-folder-v1';
  static const _legacyHistoryFolderKind = 'protected-history-v1';
  static const _legacyBackupKind = 'protected-snapshot-v1';
  static const _probeKind = 'commit-probe-v1';
  static const _probeNamePrefix = 'CredPivot-connection-probe-';
  static const _probeFields = 'id,name,mimeType,ownedByMe,trashed,appProperties,createdTime';
  static const _probeLifetime = Duration(hours: 24);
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
  ({String location, int sequence, Map<String, _DriveVersion> deferred,
    _DriveVersion? cursor, bool cursorImportant, int sweepLimit})? _prunedThrough;
  int _generation = 0;
  int _authAttempt = 0;
  int _storageDeleteAttempt = 0;

  static bool get available => (Platform.isAndroid && _androidEnabled) || (Platform.isMacOS && _clientId.isNotEmpty);

  static PlatformException error(String key) => PlatformException(code: key, message: tr(key));

  Future<Map<String, dynamic>> _agent(Map<String, dynamic> request) async =>
      AgentBridge.payloadOf(await AgentBridge.request(request));

  int nextAuthAttempt() => ++_authAttempt;

  void recordAuthEvent(int attempt, String stage, String outcome, {int? httpStatus, String? reason}) {
    // 诊断上报不能让授权等待，也不能改变授权结果。
    unawaited(_agent({
      'type': 'diagnostic_google_drive_auth', 'attempt': attempt, 'stage': stage, 'outcome': outcome,
      if (httpStatus != null) 'http_status': httpStatus,
      if (reason != null) 'reason': reason,
    }).then<void>((_) {}, onError: (Object _, StackTrace __) {}));
  }

  void _logStorageDelete(int? attempt, String stage, {String? file, int? status, String? code, int? count}) {
    if (attempt == null) return;
    if (Platform.isAndroid) {
      final safeFile = file != null && _identifier.hasMatch(file) ? file : '-';
      debugPrint('google_drive_delete attempt=$attempt stage=$stage file=$safeFile status=${status ?? 0} count=${count ?? 0}');
      return;
    }
    unawaited(_channel.invokeMethod<void>('googleDriveDeleteDiagnostic', {
      'attempt': attempt, 'stage': stage,
      if (file != null) 'file': file,
      if (status != null) 'status': status,
      if (code != null) 'code': code,
      if (count != null) 'count': count,
    }).catchError((Object _) {}));
  }

  void recordAuthFailure(int attempt, String stage, Object problem) {
    final key = problem is PlatformException ? problem.code : problem is AgentException
        ? (problem.code == 'sync_error' ? problem.message : problem.code)
        : '';
    final reason = switch (key) {
      'sync.errors.network' || 'sync.errors.timeout' || 'sync.errors.tls' => 'network',
      'sync.errors.locked' || 'locked' => 'vault_locked',
      'sync.googleDrive.buildConfig' => 'not_configured',
      'sync.errors.busy' || 'sync_busy' => 'busy',
      'sync.googleDrive.cancelled' => 'cancelled',
      'sync.errors.keychain' => 'keychain',
      'sync.googleDrive.accountMismatch' => 'account_mismatch',
      'sync.googleDrive.folderMissing' => 'folder_missing',
      'sync.errors.configuration' || 'sync.googleDrive.settingsWrite' => 'configuration',
      'sync.googleDrive.authorization' => 'provider_error',
      'sync.googleDrive.apiDisabled' => 'api_not_enabled',
      'sync.googleDrive.scope' => 'insufficient_permissions',
      'sync.googleDrive.access' => 'permission_denied',
      'sync.errors.rateLimited' => 'rate_limited',
      'sync.errors.server' => 'server_error',
      'sync.googleDrive.quota' => 'storage_quota',
      'sync.googleDrive.probeConcurrent' => 'concurrent_create',
      'sync.googleDrive.probeCleanup' => 'probe_cleanup',
      'sync.errors.format' || 'sync.errors.integrity' => 'invalid_response',
      'auth_required' => 'auth_required',
      _ => 'unexpected_error',
    };
    recordAuthEvent(attempt, stage, reason == 'cancelled' ? 'cancelled' : 'failed', reason: reason);
  }

  String? _providerAuthReason(Object? code) => switch (code) {
    'invalid_client' => 'invalid_client',
    'invalid_grant' => 'invalid_grant',
    'unauthorized_client' => 'unauthorized_client',
    'redirect_uri_mismatch' => 'redirect_uri_mismatch',
    'access_denied' => 'access_denied',
    'invalid_scope' => 'invalid_scope',
    'invalid_request' => 'invalid_request',
    'server_error' => 'server_error',
    'temporarily_unavailable' => 'temporarily_unavailable',
    'org_internal' => 'org_internal',
    'admin_policy_enforced' => 'admin_policy_enforced',
    'disallowed_useragent' => 'disallowed_useragent',
    'unsupported_grant_type' => 'unsupported_grant_type',
    'invalid_token' || 'authError' || 'UNAUTHENTICATED' => 'invalid_token',
    'accessNotConfigured' || 'SERVICE_DISABLED' => 'api_not_enabled',
    'insufficientPermissions' || 'ACCESS_TOKEN_SCOPE_INSUFFICIENT' => 'insufficient_permissions',
    'forbidden' || 'PERMISSION_DENIED' => 'permission_denied',
    'rateLimitExceeded' || 'userRateLimitExceeded' || 'RESOURCE_EXHAUSTED' => 'rate_limited',
    'storageQuotaExceeded' => 'storage_quota',
    'notFound' || 'NOT_FOUND' => 'not_found',
    'badRequest' => 'bad_request',
    'invalid' || 'INVALID_ARGUMENT' => 'invalid_argument',
    'alreadyExists' || 'ALREADY_EXISTS' => 'already_exists',
    _ => null,
  };

  String _authReplyReason(_DriveReply reply) {
    try {
      final error = reply.object['error'];
      if (error is Map) {
        for (final field in ['errors', 'details']) {
          final entries = error[field];
          if (entries is! List) continue;
          for (final entry in entries.whereType<Map>()) {
            final reason = _providerAuthReason(entry['reason']);
            if (reason != null) return reason;
          }
        }
        return _providerAuthReason(error['status']) ?? 'provider_error';
      }
      return _providerAuthReason(error) ?? 'provider_error';
    } on PlatformException {
      return 'invalid_response';
    }
  }

  Future<_DriveReply> _authRequest(int attempt, String stage, Future<_DriveReply> Function() send) async {
    recordAuthEvent(attempt, stage, 'start');
    try {
      final reply = await send();
      final ok = reply.status >= 200 && reply.status < 300;
      recordAuthEvent(attempt, stage, ok ? 'ok' : 'failed',
          httpStatus: reply.status, reason: ok ? null : _authReplyReason(reply));
      return reply;
    } catch (e) {
      recordAuthFailure(attempt, stage, e);
      rethrow;
    }
  }

  Future<Map<String, dynamic>> activeSettings() async {
    final result = await _agent({'type': 'app_settings_get'});
    return presentIfConfigured(result['settings'] as Map);
  }

  Map<String,dynamic> presentIfConfigured(Map settings) {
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
    if (Platform.isMacOS) {
      unawaited(_channel.invokeMethod<void>('googleDriveCancelTransfers').catchError((Object _) {}));
    }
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
    SyncCiphertext? bodyFile, SyncCiphertext? outputFile, bool digest = false,
  }) async {
    _check(generation);
    if (Platform.isMacOS) {
      // 令牌和 Drive API 都从这里出去，交给 URLSession 使用系统代理。浏览器登录和 127.0.0.1 回调不经过这里。
      try {
        final reply = await _channel.invokeMapMethod<String, dynamic>('googleDriveRequest', {
          'method': method,
          'url': uri.toString(),
          if (Zone.current[_cleanupScope] case final int run) ...{
            'cleanup_meter': run, 'cleanup_role': cleanupRole(method,uri,limit),
          },
          'headers': headers,
          'limit': limit,
          if (bytes != null) 'body': bytes is Uint8List ? bytes : Uint8List.fromList(bytes),
          if (bodyFile != null) 'body_file': bodyFile.ticket,
          if (outputFile != null) 'output_file': outputFile.ticket,
          if (digest) 'digest': true,
        });
        _check(generation);
        if (reply == null) throw error('sync.errors.network');
        final status = reply['status'], body = reply['body'], location = reply['location'], date = reply['date'];
        if (status is! int || body is! Uint8List) throw error('sync.errors.format');
        if ((location != null && location is! String) || (date != null && date is! String)) {
          throw error('sync.errors.format');
        }
        return _DriveReply(status, body, location as String?, date as String?,
            digest: reply['sha256'] as String?, transferredBytes: reply['bytes'] as int?);
      } on PlatformException {
        _check(generation);
        rethrow;
      }
    }
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 20);
    _clients.add(client);
    const timeout = Duration(seconds: 60);
    try {
      final request = await client.openUrl(method, uri).timeout(timeout);
      request.followRedirects = false;
      headers.forEach((name, value) => request.headers.set(name, value));
      if (bodyFile != null) {
        if (bytes != null || bodyFile.bytes == null) throw error('sync.errors.format');
        request.contentLength = bodyFile.bytes!;
        await request.addStream(bodyFile.openRead()).timeout(timeout);
      } else if (bytes != null) {
        request.contentLength = bytes.length;
        request.add(bytes);
      }
      final response = await request.close().timeout(timeout);
      final ceiling = (outputFile != null || digest) && response.statusCode != 200 ? min(limit, 65536) : limit;
      if (response.contentLength > ceiling) throw error('sync.errors.responseTooLarge');
      if ((outputFile != null || digest) && response.statusCode == 200) {
        final copied = await SyncCiphertext.consume(response.timeout(timeout), path: outputFile?.path, limit: ceiling);
        _check(generation);
        return _DriveReply(response.statusCode, Uint8List(0), response.headers.value('location'),
            response.headers.value(HttpHeaders.dateHeader), digest: copied.sha256, transferredBytes: copied.bytes);
      }
      final body = BytesBuilder(copy: false);
      await for (final chunk in response.timeout(timeout)) {
        if (body.length + chunk.length > ceiling) throw error('sync.errors.responseTooLarge');
        body.add(chunk);
      }
      _check(generation);
      return _DriveReply(response.statusCode, body.takeBytes(),
          response.headers.value('location'), response.headers.value(HttpHeaders.dateHeader));
    } on HandshakeException {
      _check(generation);
      throw error('sync.errors.tls');
    } on IOException {
      _check(generation);
      throw error('sync.errors.network');
    } on TimeoutException {
      _check(generation);
      throw error('sync.errors.timeout');
    } finally {
      client.close(force: true);
      _clients.remove(client);
    }
  }

  Future<GoogleDriveConnection> _exchange(int generation, int attempt, Map<String, String> fields) async {
    final stage = fields['grant_type'] == 'refresh_token' ? 'token_refresh' : 'token_exchange';
    final body = Uri(queryParameters: {
      'client_id': _clientId,
      if (_clientSecret.isNotEmpty) 'client_secret': _clientSecret,
      ...fields,
    }).query;
    final reply = await _authRequest(attempt, stage, () =>
        _http(generation, 'POST', Uri.https('oauth2.googleapis.com', '/token'),
            headers: {'content-type': 'application/x-www-form-urlencoded'}, bytes: utf8.encode(body)));
    if (reply.status == 429) throw error('sync.errors.rateLimited');
    if (reply.status >= 500) throw error('sync.errors.server');
    if (reply.status != 200) throw error('sync.googleDrive.authorization');
    try {
      final response = reply.object;
      final token = response['access_token'], seconds = response['expires_in'];
      if (token is! String || token.isEmpty || seconds is! int || seconds < 1) {
        throw error('sync.googleDrive.authorization');
      }
      return GoogleDriveConnection(token, DateTime.now().add(Duration(seconds: max(0, seconds - 60))),
          authAttempt: attempt, refreshToken: response['refresh_token'] as String?);
    } catch (_) {
      recordAuthEvent(attempt, stage, 'failed', httpStatus: reply.status, reason: 'invalid_response');
      rethrow;
    }
  }

  Future<GoogleDriveConnection> _macAuthorize(int generation, int attempt, String? email) async {
    if (_callback != null) throw error('sync.errors.busy');
    final verifier = _randomString(), state = _randomString();
    final digest = await _hash(utf8.encode(verifier));
    final challenge = base64UrlEncode([
      for (var i = 0; i < digest.length; i += 2) int.parse(digest.substring(i, i + 2), radix: 16),
    ]).replaceAll('=', '');
    recordAuthEvent(attempt, 'listener', 'start');
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    recordAuthEvent(attempt, 'listener', 'ok');
    final redirect = 'http://127.0.0.1:${server.port}/oauth/google-drive';
    _callback = server;
    final code = Completer<String?>();
    var received = false;
    var rejectedLogged = false;
    final listener = server.listen((request) async {
      final params = request.uri.queryParameters;
      if (request.method != 'GET' || request.uri.path != '/oauth/google-drive' ||
          params['state'] != state || received) {
        if (request.uri.path == '/oauth/google-drive' && !rejectedLogged) {
          rejectedLogged = true;
          recordAuthEvent(attempt, 'callback', 'ignored',
              reason: params['state'] != state ? 'state_mismatch' : 'invalid_callback');
        }
        request.response.statusCode = 400;
        await request.response.close();
        return;
      }
      received = true;
      final callbackError = params['error'], callbackCode = params['code'];
      if (callbackError != null) {
        recordAuthEvent(attempt, 'callback', 'failed', reason: _providerAuthReason(callbackError) ?? 'provider_error');
      } else if (callbackCode == null || callbackCode.isEmpty) {
        recordAuthEvent(attempt, 'callback', 'failed', reason: 'missing_code');
      } else {
        recordAuthEvent(attempt, 'callback', 'ok');
      }
      request.response.headers.set('cache-control', 'no-store');
      request.response.headers.contentType = ContentType.text;
      request.response.write(tr('sync.googleDrive.returnToApp'));
      try { await request.response.close(); }
      finally {
        if (!code.isCompleted) code.complete(callbackError == null ? callbackCode : null);
      }
    }, onDone: () {
      if (!code.isCompleted) {
        recordAuthEvent(attempt, 'callback', 'cancelled', reason: 'listener_closed');
        code.complete(null);
      }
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
      recordAuthEvent(attempt, 'browser', 'start');
      try {
        await _channel.invokeMethod<void>('googleDriveOpenAuthorization', url.toString());
        recordAuthEvent(attempt, 'browser', 'ok');
      } catch (e) {
        recordAuthFailure(attempt, 'browser', e);
        rethrow;
      }
      authorizationCode = await code.future.timeout(const Duration(minutes: 3), onTimeout: () {
        recordAuthEvent(attempt, 'callback', 'failed', reason: 'timeout');
        return null;
      });
    } finally {
      await listener.cancel();
      await server.close(force: true);
      if (identical(_callback, server)) _callback = null;
    }
    _check(generation);
    if (authorizationCode == null || authorizationCode.isEmpty) throw error('sync.googleDrive.cancelled');
    final session = await _exchange(generation, attempt, {
      'grant_type': 'authorization_code', 'code': authorizationCode,
      'redirect_uri': redirect, 'code_verifier': verifier,
    });
    if (session.refreshToken?.isNotEmpty != true) {
      recordAuthEvent(attempt, 'token_exchange', 'failed', reason: 'missing_refresh_token');
      throw error('sync.googleDrive.authorization');
    }
    return session;
  }

  Future<String> _androidToken(int attempt, {String? email, bool interactive = false, String? expiredToken}) async {
    final stage = interactive ? 'android_authorize' : 'token_refresh';
    recordAuthEvent(attempt, stage, 'start');
    try {
      final result = await _channel.invokeMethod<String>('googleDriveAndroidAuthorize', {
        'email': email, 'interactive': interactive, 'expired_token': expiredToken,
      });
      if (result == null || result.isEmpty) throw error('sync.googleDrive.authorization');
      recordAuthEvent(attempt, stage, 'ok');
      return result;
    } on PlatformException catch (problem) {
      recordAuthFailure(attempt, stage, problem);
      throw error(problem.code);
    }
  }

  Future<GoogleDriveConnection> authorize({required int attempt, String? email}) async {
    recordAuthEvent(attempt, 'authorize', 'start');
    try {
      if (!available) throw error('sync.googleDrive.buildConfig');
      final generation = _generation;
      final session = Platform.isAndroid
          ? GoogleDriveConnection(await _androidToken(attempt, email: email, interactive: true),
              DateTime.now().add(const Duration(minutes: 50)), authAttempt: attempt)
          : await _macAuthorize(generation, attempt, email);
      final reply = await _authRequest(attempt, 'account', () => _drive(generation, session, 'GET', '/drive/v3/about',
          query: {'fields': 'user(permissionId,emailAddress)'}));
      _expect(reply, {200});
      final user = reply.object['user'];
      if (user is! Map || user['emailAddress'] is! String || (user['emailAddress'] as String).isEmpty) {
        recordAuthEvent(attempt, 'account', 'failed', reason: 'invalid_response');
        throw error('sync.googleDrive.authorization');
      }
      session.accountId = _id(user['permissionId']);
      session.email = user['emailAddress'] as String;
      _check(generation);
      recordAuthEvent(attempt, 'authorize', 'ok');
      return session;
    } catch (e) {
      recordAuthFailure(attempt, 'authorize', e);
      rethrow;
    }
  }

  Future<_DriveReply> _drive(int generation, GoogleDriveConnection session, String method, String path, {
    Map<String, String> query = const {}, Map<String, String> headers = const {},
    String? contentType, List<int>? bytes, int limit = 1024 * 1024,
    SyncCiphertext? bodyFile, SyncCiphertext? outputFile, bool digest = false,
  }) async {
    final uri = Uri.https('www.googleapis.com', path, query);
    Future<_DriveReply> send() => _http(generation, method, uri, headers: {
      ...headers,
      'authorization': 'Bearer ${session.token}',
      if (contentType != null) 'content-type': contentType,
    }, bytes: bytes, limit: limit, bodyFile: bodyFile, outputFile: outputFile, digest: digest);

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
      session.token = await _androidToken(session.authAttempt, email: session.email, expiredToken: expired ? session.token : null);
      session.expires = DateTime.now().add(const Duration(minutes: 50));
    } else {
      final refresh = session.refreshToken;
      if (refresh == null) {
        recordAuthEvent(session.authAttempt, 'token_refresh', 'failed', reason: 'missing_refresh_token');
        throw error('sync.googleDrive.authorization');
      }
      final renewed = await _exchange(generation, session.authAttempt, {'grant_type': 'refresh_token', 'refresh_token': refresh});
      session.token = renewed.token;
      session.expires = renewed.expires;
    }
    _check(generation);
  }

  void _expect(_DriveReply reply, Set<int> expected, {String failure = 'sync.errors.operation'}) {
    if (expected.contains(reply.status)) return;
    if (reply.status == 401) throw error('sync.googleDrive.authorization');
    if (reply.status == 403) {
      switch (_authReplyReason(reply)) {
        case 'rate_limited': throw error('sync.errors.rateLimited');
        case 'storage_quota': throw error('sync.googleDrive.quota');
        case 'api_not_enabled': throw error('sync.googleDrive.apiDisabled');
        case 'insufficient_permissions': throw error('sync.googleDrive.scope');
        default: throw error('sync.googleDrive.access');
      }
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
      final reply = await _authRequest(session.authAttempt, 'folder_list',
          () => _drive(generation, session, 'GET', '/drive/v3/files', query: {
        'spaces': 'drive',
        'q': "trashed = false and mimeType = '$_folderType' and "
            "(appProperties has { key='credpivot' and value='vault-v2' } or "
            "appProperties has { key='credpivot' and value='vault-v1' })",
        'fields': 'nextPageToken,files(id,name,appProperties)',
        'pageSize': '100',
        if (page != null) 'pageToken': page,
      }));
      _expect(reply, {200});
      final result = reply.object;
      for (final value in (result['files'] as List).whereType<Map>()) {
        final properties = value['appProperties'], name = value['name'];
        if (properties is! Map || name is! String) throw error('sync.errors.format');
        final id = _id(value['id']);
        if (properties['credpivot'] == 'vault-v1' || properties['credpivot'] == 'vault-v2') {
          folders.add(await _settings(session, id, _id(properties['root']), name));
        }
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

  Future<void> _removeProbeFile(int generation, GoogleDriveConnection session, String id, String nonce,
      {DateTime? olderThan}) async {
    final path = '/drive/v3/files/$id';
    final reply = await _drive(generation, session, 'GET', path, query: {'fields': _probeFields});
    if (reply.status == 404) return;
    _expect(reply, {200}, failure: 'sync.googleDrive.probeCleanup');
    final file = reply.object, properties = reply.object['appProperties'];
    if (file['id'] != id || file['ownedByMe'] != true || file['trashed'] != false ||
        file['mimeType'] != 'application/json' || file['name'] != '$_probeNamePrefix$nonce.json' ||
        properties is! Map || properties['credpivot'] != _probeKind || properties['probe'] != nonce) {
      throw error('sync.googleDrive.probeCleanup');
    }
    if (olderThan != null) {
      final created = DateTime.tryParse(file['createdTime']?.toString() ?? '');
      if (created == null || !created.isBefore(olderThan)) return;
    }
    final removed = await _drive(generation, session, 'DELETE', path);
    recordAuthEvent(session.authAttempt, 'probe_cleanup', {200, 204, 404}.contains(removed.status) ? 'ok' : 'failed',
        httpStatus: removed.status);
    _expect(removed, {200, 204, 404}, failure: 'sync.googleDrive.probeCleanup');
    final visible = await _drive(generation, session, 'GET', path, query: {'fields': 'id'});
    _expect(visible, {404}, failure: 'sync.googleDrive.probeCleanup');
  }

  Future<void> _removeAbandonedProbeFiles(int generation, GoogleDriveConnection session) async {
    try {
      final reply = await _drive(generation, session, 'GET', '/drive/v3/files', query: {
        'spaces': 'drive',
        'q': "trashed = false and 'me' in owners and appProperties has { key='credpivot' and value='$_probeKind' }",
        'orderBy': 'createdTime',
        'fields': 'files(id,appProperties)',
        'pageSize': '3',
      });
      _expect(reply, {200}, failure: 'sync.googleDrive.probeCleanup');
      final serverTime = _serverTime(reply.date);
      final files = reply.object['files'];
      if (serverTime == null || files is! List) return;
      final cutoff = serverTime.subtract(_probeLifetime);
      for (final file in files.whereType<Map>().take(3)) {
        final properties = file['appProperties'];
        final nonce = properties is Map ? properties['probe'] : null;
        if (nonce is String && nonce.length == 43 && _identifier.hasMatch(nonce)) {
          await _removeProbeFile(generation, session, _id(file['id']), nonce, olderThan: cutoff);
        }
      }
    } catch (problem) {
      _check(generation);
      recordAuthFailure(session.authAttempt, 'probe_cleanup', problem);
    }
  }

  bool hasPublicationCheck(GoogleDriveConnection session) => session._publicationProbeGeneration == _generation;

  Future<GoogleDriveProbeResult> checkPublication(GoogleDriveConnection session, {bool restoring = false}) async {
    final generation = _generation;
    session._publicationProbeGeneration = null;
    try {
      final state = await _agent({'type': 'status'});
      _check(generation);
      if (!restoring && state['unlocked'] != true) throw error('sync.errors.locked');
      if (restoring && (state['vault_exists'] != false || state['unlocked'] == true)) {
        throw error('sync.bootstrap.existing');
      }
      final result = await _probePublication(generation, session).timeout(const Duration(minutes: 5), onTimeout: () {
        _check(generation);
        cancel();
        throw error('sync.errors.timeout');
      });
      _check(generation);
      session._publicationProbeGeneration = generation;
      return result;
    } catch (problem) {
      recordAuthFailure(session.authAttempt, 'publication_probe', problem);
      rethrow;
    }
  }

  Future<GoogleDriveProbeResult> _probePublication(int generation, GoogleDriveConnection session) async {
    final attempt = session.authAttempt;
    recordAuthEvent(attempt, 'publication_probe', 'start');
    await _removeAbandonedProbeFiles(generation, session);
    final id = (await _ids(generation, session, 1)).single;
    final path = '/drive/v3/files/$id';
    final nonce = _randomString();
    final metadata = {
      'id': id, 'name': '$_probeNamePrefix$nonce.json', 'mimeType': 'application/json',
      'appProperties': {'credpivot': _probeKind, 'probe': nonce},
    };
    final candidates = [
      for (var index = 0; index < 2; index++)
        Uint8List.fromList(utf8.encode(jsonEncode({'probe': nonce, 'candidate': index}))),
    ];
    Future<_DriveReply> create(Uint8List bytes) =>
        _create(generation, session, metadata, bytes, 'application/json', ignoreDefaultVisibility: true);
    bool created(_DriveReply reply) => reply.status == 200 || reply.status == 201;
    var needsCleanup = true;
    try {
      // 两个请求使用相同预分配 ID 和不同内容。两边都结束后才能清理。
      final replies = await Future.wait(candidates.map(create));
      final winners = replies.where(created).length;
      final conflicts = replies.where((reply) => reply.status == 409).length;
      for (final reply in replies) {
        final expected = created(reply) || reply.status == 409;
        recordAuthEvent(attempt, 'probe_concurrent_create', expected ? 'ok' : 'failed', httpStatus: reply.status);
      }
      for (final reply in replies) {
        _expect(reply, {200, 201, 409}, failure: 'sync.googleDrive.probeConcurrent');
      }
      if (winners != 1 || conflicts != 1) throw error('sync.googleDrive.probeConcurrent');
      final winner = created(replies.first) ? 0 : 1;
      final visible = await _drive(generation, session, 'GET', path, query: {'alt': 'media'}, limit: 1024);
      if (replies[winner].object['id'] != id || visible.status != 200 ||
          utf8.decode(visible.bytes) != utf8.decode(candidates[winner])) {
        throw error('sync.googleDrive.probeConcurrent');
      }

      await _removeProbeFile(generation, session, id, nonce);
      final late = await create(candidates[1 - winner]);
      final GoogleDriveProbeResult result;
      if (created(late)) {
        final returnedId = _id(late.object['id']);
        if (returnedId != id) {
          await _removeProbeFile(generation, session, returnedId, nonce);
        }
        recordAuthEvent(attempt, 'probe_recreate', 'blocked', httpStatus: late.status,
            reason: returnedId == id ? 'deleted_id_reusable' : 'probe_inconclusive');
        await _removeProbeFile(generation, session, id, nonce);
        result = returnedId == id ? GoogleDriveProbeResult.reuseAllowed : GoogleDriveProbeResult.inconclusive;
      } else {
        final after = await _drive(generation, session, 'GET', path, query: {'fields': 'id'});
        _expect(after, {404}, failure: 'sync.googleDrive.probeCleanup');
        recordAuthEvent(attempt, 'probe_recreate', 'ignored',
            httpStatus: late.status, reason: _authReplyReason(late));
        // 用新 ID 重放同一份创建请求，排除权限、配额和请求内容影响。
        final controlId = (await _ids(generation, session, 1)).single;
        if (controlId == id) throw error('sync.errors.integrity');
        var controlPassed = false;
        try {
          final control = await _create(generation, session, {...metadata, 'id': controlId},
              candidates[1 - winner], 'application/json', ignoreDefaultVisibility: true);
          controlPassed = created(control) && control.object['id'] == controlId;
          recordAuthEvent(attempt, 'probe_recreate_control', controlPassed ? 'ok' : 'failed',
              httpStatus: control.status, reason: controlPassed ? null : _authReplyReason(control));
          if (created(control) && !controlPassed) {
            final returned = _id(control.object['id']);
            await _removeProbeFile(generation, session, returned, nonce);
          }
        } finally {
          if (generation == _generation) await _removeProbeFile(generation, session, controlId, nonce);
        }
        final rejected = controlPassed && late.status == 409;
        recordAuthEvent(attempt, 'probe_recreate', rejected ? 'ok' : 'ignored',
            httpStatus: late.status, reason: rejected ? 'deleted_id_rejected' : 'probe_inconclusive');
        result = rejected ? GoogleDriveProbeResult.reuseRejected : GoogleDriveProbeResult.inconclusive;
      }
      needsCleanup = false;
      recordAuthEvent(attempt, 'publication_probe', 'ok');
      return result;
    } finally {
      if (needsCleanup && generation == _generation) {
        try { await _removeProbeFile(generation, session, id, nonce); }
        catch (problem) { recordAuthFailure(attempt, 'probe_cleanup', problem); }
      }
    }
  }

  Future<Map<String, dynamic>> createFolder(GoogleDriveConnection session, String label) async {
    final generation = _generation;
    final ids = await _ids(generation, session, 4);
    final reply = await _authRequest(session.authAttempt, 'folder_create', () => _drive(generation, session, 'POST', '/drive/v3/files',
        query: {'fields': 'id'}, contentType: 'application/json', bytes: utf8.encode(jsonEncode({
          'id': ids[0], 'name': label, 'mimeType': _folderType,
          'appProperties': {'credpivot': 'vault-v2', 'root': ids[1], 'commits': ids[2], 'backups': ids[3]},
        }))));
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
        props is! Map || !['vault-v1', 'vault-v2'].contains(props['credpivot']) || props['root'] != config['root_id']) {
      throw error('sync.googleDrive.folderMissing');
    }
    final legacy = props['credpivot'] == 'vault-v1';
    if (config['_legacy_layout'] != null && config['_legacy_layout'] != legacy) throw error('sync.errors.integrity');
    config['_legacy_layout'] = legacy;
    if (legacy) return;
    final commits = _id(props['commits']), backups = _id(props['backups']);
    if ({commits, backups, config['folder_id'], config['root_id']}.length != 4 ||
        (config['_commit_folder_id'] != null && config['_commit_folder_id'] != commits) ||
        (config['_backup_folder_id'] != null && config['_backup_folder_id'] != backups)) {
      throw error('sync.errors.integrity');
    }
    config['_commit_folder_id'] = commits;
    config['_backup_folder_id'] = backups;
  }

  Future<void> _ensureVaultChild(int generation, GoogleDriveConnection session, String parent,
      String id, String name, String kind) async {
    final path = '/drive/v3/files/$id';
    var reply = await _drive(generation, session, 'GET', path, query: {'fields': '$_fileFields,name'});
    if (reply.status == 404) {
      final created = await _drive(generation, session, 'POST', '/drive/v3/files',
        query: {'fields': '$_fileFields,name'}, contentType: 'application/json',
        bytes: utf8.encode(jsonEncode({
          'id': id, 'name': name, 'mimeType': _folderType, 'parents': [parent],
          'appProperties': {'credpivot': kind},
        })));
      _expect(created, {200, 201, 409}, failure: 'sync.errors.upload');
      reply = created.status == 409
          ? await _drive(generation, session, 'GET', path, query: {'fields': '$_fileFields,name'}) : created;
    }
    _expect(reply, {200, 201}, failure: 'sync.errors.integrity');
    if (!_isVaultChild(reply.object, parent, name, kind) || reply.object['id'] != id) throw error('sync.errors.integrity');
  }

  Future<void> _verifyVaultChildren(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, _DriveVersion tip) async {
    if (config['_legacy_layout'] == true) return;
    final parent = _id(config['folder_id']);
    Future<void> verify(String field, String name, String kind) async {
      final id = _id(config[field]);
      final reply = await _drive(generation, session, 'GET', '/drive/v3/files/$id',
          query: {'fields': '$_fileFields,name'});
      _expect(reply, {200}, failure: 'sync.cleanup.changed');
      if (reply.object['id'] != id || !_isVaultChild(reply.object, parent, name, kind)) {
        throw error('sync.cleanup.changed');
      }
    }
    await verify('_backup_folder_id', 'backups', _backupFolderKind);
    if (tip.sequence > 1) await verify('_commit_folder_id', 'commits', _commitFolderKind);
  }

  Future<GoogleDriveConnection> _configuredConnection(int generation, Map<String, dynamic> config,
      {bool compatibilityOnly = false}) async {
    if (_connectionLocation == config['location'] && _connection != null) return _connection!;
    final attempt = nextAuthAttempt();
    String? refresh;
    if (Platform.isMacOS) {
      refresh = await _readToken(config['location'], attempt, compatibilityOnly: compatibilityOnly);
      if (refresh == null) {
        recordAuthEvent(attempt, 'credential_read', 'failed', reason: 'missing_refresh_token');
        throw error('sync.googleDrive.authorization');
      }
    }
    _check(generation);
    final session = GoogleDriveConnection('', DateTime.fromMillisecondsSinceEpoch(0),
        authAttempt: attempt, refreshToken: refresh)
      ..accountId = config['account_id'] as String
      ..email = config['account_email'] as String;
    _connection = session;
    _connectionLocation = config['location'] as String;
    return session;
  }

  /// 配置窗口优先使用已保存的刷新令牌。令牌缺失、过期或账号不符时由调用方改走重新授权。
  Future<GoogleDriveConnection> resumeAuthorization(Map<String, dynamic> config) async {
    final generation = _generation;
    final session = await _configuredConnection(generation, config);
    try {
      final reply = await _authRequest(session.authAttempt, 'account', () => _drive(
          generation, session, 'GET', '/drive/v3/about',
          query: {'fields': 'user(permissionId,emailAddress)'}));
      _expect(reply, {200}, failure: 'sync.googleDrive.authorization');
      final user = reply.object['user'];
      final email = user is Map ? user['emailAddress'] : null;
      if (user is! Map || email is! String || email.isEmpty ||
          _id(user['permissionId']) != config['account_id'] || email != config['account_email']) {
        recordAuthEvent(session.authAttempt, 'account', 'failed', reason: 'account_mismatch');
        throw error('sync.googleDrive.accountMismatch');
      }
      _check(generation);
      return session;
    } catch (e) {
      if (_connectionLocation == config['location']) {
        _connection = null;
        _connectionLocation = null;
      }
      rethrow;
    }
  }

  Future<String?> _readToken(Object? location, int attempt, {bool compatibilityOnly = false}) async {
    try {
      final token = await _channel.invokeMethod<String>('googleDriveReadToken', {
        'location': location,
        if (compatibilityOnly) 'compatibility_only': true,
      });
      if (token != null) recordAuthEvent(attempt, 'credential_read', 'ok');
      return token;
    } catch (e) {
      recordAuthFailure(attempt, 'credential_read', e);
      rethrow;
    }
  }

  Future<void> _writeToken(Object? location, String? token, {int? attempt}) async {
    if (Platform.isMacOS) {
      if (attempt != null) recordAuthEvent(attempt, 'credential_write', 'start');
      try {
        await _channel.invokeMethod<void>('googleDriveWriteToken', {'location': location, 'token': token});
        if (attempt != null) recordAuthEvent(attempt, 'credential_write', 'ok');
      } catch (e) {
        if (attempt != null) recordAuthFailure(attempt, 'credential_write', e);
        rethrow;
      }
    }
  }

  Future<Map<String, dynamic>> _save(Map<String, dynamic> settings, Map<String, dynamic> values) async {
    final existing = values['location'] == settings['location'] && settings.isNotEmpty;
    final session = values['drive_connection'] as GoogleDriveConnection?;
    if (!existing && session == null) throw error('sync.googleDrive.authorization');
    if (session != null && (session.accountId != values['account_id'] || session.email != values['account_email'])) {
      recordAuthEvent(session.authAttempt, 'connection_save', 'failed', reason: 'account_mismatch');
      throw error('sync.googleDrive.accountMismatch');
    }
    const configKeys = ['folder_id', 'root_id', 'account_id', 'account_email', 'label', 'location', 'automatic', 'interval_seconds'];
    final config = {for (final key in configKeys) key: values[key]};
    final generation = _generation;
    if (session != null) recordAuthEvent(session.authAttempt, 'connection_save', 'start');
    final previousToken = existing && session != null && Platform.isMacOS
        ? await _readToken(config['location'], session.authAttempt)
        : null;
    if (session != null) await _writeToken(config['location'], session.refreshToken, attempt: session.authAttempt);
    try {
      _check(generation);
      await _agent({'type': 'sync_google_drive_configure', 'settings': config});
    } catch (e) {
      if (session != null) {
        recordAuthFailure(session.authAttempt, 'connection_save', e);
        try { await _writeToken(config['location'], previousToken); } catch (_) {}
      }
      rethrow;
    }
    if (session != null) recordAuthEvent(session.authAttempt, 'connection_save', 'ok');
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
    final legacy = config['_legacy_layout'] == true;
    final sequence = value['sequence'];
    final previousCommitBytes = legacy ? 0 : value['previous_commit_bytes'];
    if (value['format'] != (legacy ? 'credpivot-drive-v1' : 'credpivot-commit-v1') || value['head'] is! Map<String, dynamic> ||
        value['folder_id'] != config['folder_id'] || value['root_id'] != config['root_id'] ||
        sequence is! int || sequence < 1 || sequence > 9007199254740991 ||
        previousCommitBytes is! int || previousCommitBytes < 0 || previousCommitBytes > 9007199254740991 ||
        (sequence <= 2 && previousCommitBytes != 0)) {
      throw error('sync.errors.format');
    }
    final next = _id(value['next_id']), snapshot = _id(value['snapshot_id']);
    final metadata = legacy ? null : _id(value['metadata_id']);
    final head = value['head'] as Map<String, dynamic>;
    final lineage = head['lineage'];
    if (!legacy && (lineage is! Map || lineage['sequence'] != sequence)) throw error('sync.errors.remoteLayout');
    final previous = value['previous_id'] == null ? null : _id(value['previous_id']);
    final preservePrevious = value['preserve_previous'];
    if ({next, snapshot, if (metadata != null) metadata, id}.length != (legacy ? 3 : 4) || previous == id ||
        (sequence == 1) != (id == config['root_id']) ||
        (sequence == 1) != (previous == null) || (sequence == 1) != (head['parent'] == null) ||
        (value.containsKey('preserve_previous') && preservePrevious is! bool) ||
        (preservePrevious == true && previous == null) ||
        head['revision'] is! String || head['mac'] is! String) {
      throw error('sync.errors.integrity');
    }
    return _DriveVersion(id, next, snapshot, metadata, sequence, previous, head, preservePrevious == true,
        previousCommitBytes, reply.bytes.length);
  }

  bool _linked(_DriveVersion prior, _DriveVersion next) => next.id == prior.nextId &&
      next.previousId == prior.id && next.sequence == prior.sequence + 1 &&
      next.head['parent'] == prior.head['revision'] &&
      (next.metadataId == null || next.previousCommitBytes == prior.historyBytes);

  String _versionName(int sequence, {String? legacyRevision}) {
    if (legacyRevision != null) return 'version-${sequence.toString().padLeft(16, '0')}-$legacyRevision.json';
    return sequence == 1 ? 'vault.json' : 'commit-${sequence.toString().padLeft(16, '0')}.json';
  }

  Future<void> _verifyCommitPlacement(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, String id, int sequence, {String? revision}) async {
    final reply = await _drive(generation, session, 'GET', '/drive/v3/files/$id',
        query: {'fields': '$_fileFields,name'});
    _expect(reply, {200}, failure: 'sync.errors.integrity');
    final file = reply.object, properties = reply.object['appProperties'];
    final legacy = config['_legacy_layout'] == true;
    final parent = config[legacy || sequence == 1 ? 'folder_id' : '_commit_folder_id'];
    if ((legacy && revision == null) || file['id'] != id || _parent(file) != parent ||
        file['name'] != _versionName(sequence, legacyRevision: legacy ? revision : null) ||
        file['mimeType'] != 'application/json' || file['ownedByMe'] != true || file['trashed'] != false ||
        properties is! Map || properties['credpivot'] != (legacy ? 'version-v1' : 'commit-v1')) {
      throw error('sync.errors.integrity');
    }
  }

  Future<_DriveVersion?> _indexedTip(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config) async {
    final legacy = config['_legacy_layout'] == true;
    final folder = _id(config[legacy ? 'folder_id' : '_commit_folder_id']);
    final kind = legacy ? 'version-v1' : 'commit-v1';
    String? page;
    final pages = <String>{};
    Map? item;
    do {
      final reply = await _drive(generation, session, 'GET', '/drive/v3/files', query: {
        'q': "'$folder' in parents and trashed = false and appProperties has { key='credpivot' and value='$kind' }",
        'fields': 'nextPageToken,incompleteSearch,files(id,name)', 'orderBy': 'name desc', 'pageSize': '1',
        if (page != null) 'pageToken': page,
      });
      _expect(reply, {200});
      final result = reply.object, items = result['files'] ?? const [];
      if (result['incompleteSearch'] == true || items is! List) throw error('sync.errors.integrity');
      if (items.isNotEmpty) {
        if (items.first is! Map) throw error('sync.errors.integrity');
        item = items.first as Map;
        break;
      }
      page = result['nextPageToken'] as String?;
      if (page != null && (!pages.add(page) || pages.length > 16)) throw error('sync.errors.integrity');
    } while (page != null);
    if (item == null) return null;
    final candidate = await _readVersion(generation, session, config, _id(item['id']));
    if (candidate == null || item['name'] != _versionName(candidate.sequence,
        legacyRevision: legacy ? candidate.head['revision'] as String : null)) throw error('sync.errors.integrity');
    if (candidate.previousId != null) {
      final prior = await _readVersion(generation, session, config, candidate.previousId!);
      if (prior == null || !_linked(prior, candidate)) throw error('sync.errors.integrity');
    }
    return candidate;
  }

  Future<_DriveVersion?> _tip(int generation, GoogleDriveConnection session, Map<String, dynamic> config) async {
    final useCache = _latestLocation == config['location'];
    final prior = useCache ? _latest : null;
    var current = await _indexedTip(generation, session, config);
    if (prior != null && (current == null || current.sequence <= prior.sequence)) {
      if (current?.sequence == prior.sequence && current?.id != prior.id) throw error('sync.errors.integrity');
      if (current?.id != prior.id) current = await _readVersion(generation, session, config, prior.id);
      if (current == null || current.nextId != prior.nextId || current.snapshotId != prior.snapshotId ||
          current.metadataId != prior.metadataId || !_sameHead(current.head, prior.head) ||
          current.preservePrevious != prior.preservePrevious) {
        throw error('sync.errors.integrity');
      }
    } else {
      current ??= await _readVersion(generation, session, config, _id(config['root_id']));
    }
    final seen = <String>{};
    while (current != null) {
      if (!seen.add(current.id) || seen.contains(current.nextId)) throw error('sync.errors.integrity');
      final next = await _readVersion(generation, session, config, current.nextId);
      if (next == null) break;
      if (!_linked(current, next)) throw error('sync.errors.integrity');
      current = next;
    }
    if (current != null) {
      if (current.sequence > 1 && config['_legacy_layout'] != true) {
        await _verifyCommitPlacement(generation, session, config, _id(config['root_id']), 1);
      }
      await _verifyCommitPlacement(generation, session, config, current.id, current.sequence,
          revision: current.head['revision'] as String);
    }
    _latest = current;
    _latestLocation = config['location'] as String;
    return current;
  }

  Future<Map<String, dynamic>> _read(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, Map<String, dynamic> args, {bool bootstrap = false}) async {
    await _verifyFolder(generation, session, config);
    final tip = await _tip(generation, session, config);
    if (tip == null) return {'empty': true, 'location': config['location'], 'legacy_head': config['_legacy_layout'] == true};
    if (args['head_only'] == true) return {'head_only':true, 'head':tip.head, 'location':config['location'], 'etag':tip.id};
    if (args['etag'] == tip.id) return {'not_modified': true, 'location': config['location'], 'etag': tip.id};
    final file = await SyncCiphertext.create(empty: bootstrap);
    var handedOff = false;
    try {
      final snapshot = await _drive(generation, session, 'GET', '/drive/v3/files/${tip.snapshotId}',
          query: {'alt': 'media'}, limit: _maxSnapshot, outputFile: file);
      if (snapshot.status == 404 && (await _tip(generation, session, config))?.id != tip.id) {
        throw error('sync.errors.remoteChanged');
      }
      _expect(snapshot, {200}, failure: 'sync.errors.integrity');
      if (snapshot.digest != tip.head['sha256']) throw error('sync.errors.integrity');
      _check(generation);
      handedOff = true;
      return {
        'location': config['location'], 'etag': tip.id, 'head': tip.head,
        'remote_file': file.ticket, 'remote_bytes': snapshot.transferredBytes,
      };
    } finally { if (!handedOff) await file.dispose(); }
  }

  Future<_DriveReply> _create(int generation, GoogleDriveConnection session, Map<String, dynamic> metadata,
      Uint8List? bytes, String type, {bool ignoreDefaultVisibility = false, SyncCiphertext? file}) async {
    final length = file?.bytes ?? bytes?.length;
    if (length == null || (file != null && bytes != null)) throw error('sync.errors.format');
    if (file != null || length > 5 * 1000 * 1000) {
      final start = await _drive(generation, session, 'POST', '/upload/drive/v3/files',
          query: {'uploadType': 'resumable', 'fields': 'id,sha256Checksum',
            if (ignoreDefaultVisibility) 'ignoreDefaultVisibility': 'true'},
          headers: {'x-upload-content-type': type, 'x-upload-content-length': '$length'},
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
          contentType: type, bytes: bytes, bodyFile: file);
    }
    final boundary = _randomString();
    final body = BytesBuilder(copy: false)
      ..add(utf8.encode('--$boundary\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${jsonEncode(metadata)}\r\n'))
      ..add(utf8.encode('--$boundary\r\nContent-Type: $type\r\n\r\n'))
      ..add(bytes!)
      ..add(utf8.encode('\r\n--$boundary--\r\n'));
    return _drive(generation, session, 'POST', '/upload/drive/v3/files',
        query: {'uploadType': 'multipart', 'fields': 'id,sha256Checksum',
          if (ignoreDefaultVisibility) 'ignoreDefaultVisibility': 'true'}, contentType: 'multipart/related; boundary=$boundary',
        bytes: body.takeBytes());
  }


  Future<void> _verifySnapshot(int generation, GoogleDriveConnection session,
      String id, Object? expectedHash, Map<String, dynamic> file) async {
    if (file['id'] != id || expectedHash is! String) throw error('sync.errors.integrity');
    var checksum = file['sha256Checksum'];
    if (checksum == null) {
      final saved = await _drive(generation, session, 'GET', '/drive/v3/files/$id',
          query: {'alt': 'media'}, limit: _maxSnapshot, digest: true);
      _expect(saved, {200}, failure: 'sync.errors.integrity');
      checksum = saved.digest;
    }
    if (checksum != expectedHash) throw error('sync.errors.integrity');
  }

  String? _parent(Map<String, dynamic> file) {
    final parents = file['parents'];
    return parents is List && parents.length == 1 ? _id(parents.single) : null;
  }

  bool _isVaultChild(Map<String, dynamic> file, String vaultFolder, String name, String kind) {
    final properties = file['appProperties'];
    return file['mimeType'] == _folderType && file['name'] == name && file['trashed'] == false &&
        file['ownedByMe'] == true && _parent(file) == vaultFolder &&
        properties is Map && properties['credpivot'] == kind;
  }

  bool _isLegacyHistoryFolder(Map<String, dynamic> file, String folder) =>
      file['mimeType'] == _folderType && file['trashed'] == false && file['ownedByMe'] == true &&
      _parent(file) == folder && (file['appProperties'] as Map?)?['credpivot'] == _legacyHistoryFolderKind;

  Future<bool> _snapshotParentAllowed(int generation, GoogleDriveConnection session,
      String folder, String? parent, {required bool legacy}) async {
    if (parent == folder) return true;
    if (!legacy || parent == null) return false;
    final reply = await _drive(generation, session, 'GET', '/drive/v3/files/$parent', query: {'fields': _fileFields});
    if (reply.status == 404) return false;
    _expect(reply, {200}, failure: 'sync.errors.integrity');
    return reply.object['id'] == parent && _isLegacyHistoryFolder(reply.object, folder);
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
        properties is! Map || properties['credpivot'] != 'snapshot-v1' || properties['slot'] != previous.id ||
        properties['metadata'] != previous.metadataId) {
      throw error('sync.errors.integrity');
    }
    await _verifySnapshot(generation, session, previous.snapshotId, previous.head['sha256'], file);
    if (!await _snapshotParentAllowed(generation, session, folder, parent, legacy: previous.metadataId == null)) {
      throw error('sync.errors.integrity');
    }
    final timestamp = protectedAt.toIso8601String();
    final updated = await _drive(generation, session, 'PATCH', path,
        query: {'fields': _snapshotFields},
        contentType: 'application/json', bytes: utf8.encode(jsonEncode({
          'appProperties': {'credpivot': 'snapshot-v1', 'slot': previous.id,
            if (previous.metadataId != null) 'metadata': previous.metadataId, 'protected_at': timestamp},
        })));
    _expect(updated, {200}, failure: 'sync.errors.upload');
    final moved = updated.object, movedProperties = moved['appProperties'];
    if (moved['id'] != previous.snapshotId || _parent(moved) != parent ||
        moved['trashed'] != false || moved['ownedByMe'] != true ||
        moved['name'] != file['name'] || moved['mimeType'] != file['mimeType'] ||
        movedProperties is! Map || movedProperties['credpivot'] != 'snapshot-v1' ||
        movedProperties['slot'] != previous.id || movedProperties['protected_at'] != timestamp) {
      throw error('sync.errors.integrity');
    }
  }

  String _snapshotMetadataName(Map head) {
    final snapshot = head['snapshot'];
    if (snapshot is! String || !_snapshotPath.hasMatch(snapshot)) throw error('sync.errors.integrity');
    final stamp = snapshot.split('_')[1];
    return 'head_${stamp}_${head['revision']}.json';
  }

  Future<bool> _verifySnapshotMetadata(int generation, GoogleDriveConnection session, String folder,
      String id, String snapshot, String slot, Map? expectedHead) async {
    final path = '/drive/v3/files/$id';
    final reply = await _drive(generation, session, 'GET', path, query: {'fields': '$_fileFields,name'});
    if (reply.status == 404) return false;
    _expect(reply, {200}, failure: 'sync.errors.integrity');
    final file = reply.object, properties = reply.object['appProperties'];
    if (file['id'] != id || _parent(file) != folder || file['ownedByMe'] != true || file['trashed'] != false ||
        file['mimeType'] != 'application/json' || properties is! Map ||
        properties['credpivot'] != 'snapshot-metadata-v1' || properties['slot'] != slot ||
        properties['snapshot'] != snapshot) throw error('sync.errors.integrity');
    final media = await _drive(generation, session, 'GET', path, query: {'alt': 'media'}, limit: _maxVersion);
    _expect(media, {200}, failure: 'sync.errors.integrity');
    final record = media.object, head = record['head'];
    if (record['format'] != 'credpivot-history' || record['version'] != 1 || head is! Map ||
        file['name'] != _snapshotMetadataName(head) ||
        (expectedHead != null && !_sameHead(head, expectedHead))) throw error('sync.errors.integrity');
    return true;
  }

  Future<void> _deleteSnapshotMetadata(int generation, GoogleDriveConnection session, String folder,
      String id, String snapshot, String slot, {Map? head, int? deleteAttempt}) async {
    if (!await _verifySnapshotMetadata(generation, session, folder, id, snapshot, slot, head)) return;
    final removed = await _drive(generation, session, 'DELETE', '/drive/v3/files/$id');
    _logStorageDelete(deleteAttempt, 'delete_response', file: id, status: removed.status);
    _expect(removed, {200, 204, 404}, failure: 'sync.cleanup.incomplete');
  }

  Future<Map<String, dynamic>> _publish(int generation, GoogleDriveConnection session, Map<String, dynamic> config,
      Map<String, dynamic> args) async {
    if (args['location'] != config['location']) throw error('sync.errors.configuration');
    final head = Map<String, dynamic>.from(args['head'] as Map);
    final resume = args['resume'] == true;
    final archiveFile = !resume && args['ovb_file'] != null ? await SyncCiphertext.inspect(args['ovb_file']) : null;
    final archive = resume || archiveFile != null ? null : base64Decode(args['ovb'] as String);
    if (archiveFile != null && archiveFile.sha256Hex != head['sha256']) throw error('sync.errors.integrity');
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

    final preservePrevious = await authorize();
    final current = await currentVersion();
    final legacy = config['_legacy_layout'] == true;
    if (resume && current != null && _sameHead(current.head, head)) {
      // 提交结果曾丢失时，先确认入口指向的仍是待发布密文，再补本地确认。
      await _verifySnapshot(generation, session, current.snapshotId, head['sha256'], {'id': current.snapshotId});
      final metadataId = current.metadataId;
      if (metadataId != null && !await _verifySnapshotMetadata(generation, session, _id(config['_backup_folder_id']),
          metadataId, current.snapshotId, current.id, current.head)) throw error('sync.errors.integrity');
      return {'published': true, 'etag': current.id};
    }
    if (!matchesBase(current)) {
      if (resume) return {'published': false};
      throw error('sync.errors.remoteChanged');
    }
    final slot = current?.nextId ?? _id(config['root_id']);
    final sequence = (current?.sequence ?? 0) + 1;
    final lineage = head['lineage'];
    if (legacy ? lineage != null : lineage is! Map || lineage['sequence'] != sequence) throw error('sync.errors.integrity');
    final folder = _id(config['folder_id']);
    final backups = legacy ? null : _id(config['_backup_folder_id']);
    final name = (head['snapshot'] as String).split('/').last;
    Future<bool> verifyStaged(String id, String? metadata) async {
      final reply = await _drive(generation, session, 'GET', '/drive/v3/files/$id', query: {'fields': _snapshotFields});
      if (reply.status == 404) return false;
      _expect(reply, {200}, failure: 'sync.errors.integrity');
      final file = reply.object, properties = reply.object['appProperties'];
      if (_parent(file) != folder || file['ownedByMe'] != true || file['trashed'] != false ||
          file['name'] != name || file['mimeType'] != 'application/octet-stream' ||
          properties is! Map || properties['credpivot'] != 'snapshot-v1' || properties['slot'] != slot || properties['metadata'] != metadata) {
        throw error('sync.errors.integrity');
      }
      await _verifySnapshot(generation, session, id, head['sha256'], file);
      return true;
    }

    final String snapshot, next;
    final String? metadata;
    final saved = args['drive_upload'];
    if (resume) {
      if (saved is! Map || saved['slot'] != slot || (!legacy && saved['metadata_id'] == null)) return {'published': false};
      snapshot = _id(saved['snapshot_id']);
      next = _id(saved['next_id']);
      metadata = legacy ? null : _id(saved['metadata_id']);
      if (!await verifyStaged(snapshot, metadata)) return {'published': false};
    } else {
      final ids = await _ids(generation, session, legacy ? 2 : 3);
      snapshot = ids[0];
      next = ids[1];
      metadata = legacy ? null : ids[2];
    }
    final record = {
      'format': legacy ? 'credpivot-drive-v1' : 'credpivot-commit-v1', 'head': head, 'snapshot_id': snapshot, 'next_id': next,
      if (metadata != null) 'metadata_id': metadata,
      'sequence': sequence, 'previous_id': current?.id, 'folder_id': folder, 'root_id': config['root_id'],
      'preserve_previous': preservePrevious && current != null,
      if (!legacy) 'previous_commit_bytes': current?.historyBytes ?? 0,
    };
    final recordBytes = Uint8List.fromList(utf8.encode(jsonEncode(record)));
    final metadataBytes = Uint8List.fromList(utf8.encode(jsonEncode({
      'format': 'credpivot-history', 'version': 1, 'head': head, 'important': false, 'retired': false,
    })));
    final stagedMetadata = resume && backups != null && metadata != null &&
        await _verifySnapshotMetadata(generation, session, backups, metadata, snapshot, slot, head);
    await _checkStorage(generation, session, folder, args['storage_limit_bytes'],
        (archiveFile?.bytes ?? archive?.length ?? 0) + recordBytes.length + (metadata == null || stagedMetadata ? 0 : metadataBytes.length));
    if (!matchesBase(await currentVersion())) throw error('sync.errors.remoteChanged');

    if (await authorize({'slot': slot, 'snapshot_id': snapshot, 'next_id': next,
        if (metadata != null) 'metadata_id': metadata}) != preservePrevious) {
      throw error('sync.errors.remoteChanged');
    }
    if (!legacy && sequence > 1) {
      await _ensureVaultChild(generation, session, folder, _id(config['_commit_folder_id']), 'commits', _commitFolderKind);
    }
    if (backups != null) await _ensureVaultChild(generation, session, folder, backups, 'backups', _backupFolderKind);
    final protectedVersion = preservePrevious ? current : null;
    if (protectedVersion != null) {
      await _protectPreviousSnapshot(generation, session, folder, protectedVersion);
      await authorize();
    }
    if (archive != null || archiveFile != null) {
      final uploaded = await _create(generation, session, {
        'id': snapshot, 'name': name, 'parents': [folder],
        'appProperties': {'credpivot': 'snapshot-v1', 'slot': slot, if (metadata != null) 'metadata': metadata},
      }, archive, 'application/octet-stream', file: archiveFile);
      if (uploaded.status == 409) {
        if (!await verifyStaged(snapshot, metadata)) throw error('sync.errors.integrity');
      } else {
        _expect(uploaded, {200, 201}, failure: 'sync.errors.upload');
        await _verifySnapshot(generation, session, snapshot, head['sha256'], uploaded.object);
      }
    }
    if (metadata != null && backups != null && !stagedMetadata) {
      final created = await _create(generation, session, {
        'id': metadata, 'name': _snapshotMetadataName(head), 'parents': [backups],
        'appProperties': {'credpivot': 'snapshot-metadata-v1', 'slot': slot, 'snapshot': snapshot},
      }, metadataBytes, 'application/json');
      _expect(created, {200, 201, 409}, failure: 'sync.errors.upload');
      if (!await _verifySnapshotMetadata(generation, session, backups, metadata, snapshot, slot, head)) {
        throw error('sync.errors.integrity');
      }
    }
    Future<_DriveReply> commitVersion() async {
      if (await authorize() != preservePrevious) {
        throw error('sync.errors.remoteChanged');
      }
      // 每个已发布版本只允许创建一个使用该 ID 的后继。
      final reply = await _create(generation, session, {
        'id': slot, 'name': _versionName(sequence, legacyRevision: legacy ? head['revision'] as String : null),
        'parents': [legacy || sequence == 1 ? folder : _id(config['_commit_folder_id'])],
        'appProperties': {'credpivot': legacy ? 'version-v1' : 'commit-v1'},
      }, recordBytes, 'application/json');
      _expect(reply, {200, 201, 409}, failure: 'sync.errors.upload');
      return reply;
    }

    Future<void> discardUnpublishedSnapshot() async {
      try {
        final winner = await _readVersion(generation, session, config, slot);
        if (winner == null || winner.snapshotId == snapshot || winner.head['snapshot'] == head['snapshot']) return;
        await authorize();
        final removed = await _drive(generation, session, 'DELETE', '/drive/v3/files/$snapshot');
        _expect(removed, {200, 204, 404}, failure: 'sync.cleanup.incomplete');
        if (backups != null && metadata != null) {
          await _deleteSnapshotMetadata(generation, session, backups, metadata, snapshot, slot, head: head);
        }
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
        visible.metadataId != metadata || visible.nextId != next || visible.previousId != current?.id || visible.sequence != sequence ||
        visible.preservePrevious != (protectedVersion != null) || (!legacy && visible.previousCommitBytes != (current?.historyBytes ?? 0))) {
      throw error('sync.errors.integrity');
    }
    _latest = visible;
    _latestLocation = config['location'] as String;
    return {'published': true, 'etag': slot,
      if (protectedVersion != null)
        'remote_backup_path': 'https://drive.google.com/file/d/${protectedVersion.snapshotId}/view'};
  }

  bool _sameHead(Object? actual, Object? expected) {
    if (actual is Map && expected is Map) {
      return actual.length == expected.length && expected.entries.every((entry) =>
          actual.containsKey(entry.key) && _sameHead(actual[entry.key], entry.value));
    }
    if (actual is List && expected is List) {
      if (actual.length != expected.length) return false;
      for (var index = 0; index < actual.length; index++) {
        if (!_sameHead(actual[index], expected[index])) return false;
      }
      return true;
    }
    return actual == expected;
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
              "appProperties has { key='credpivot' and value='commit-v1' } or "
              "appProperties has { key='credpivot' and value='version-v1' } or "
              "appProperties has { key='credpivot' and value='$_legacyBackupKind' } or "
              "appProperties has { key='credpivot' and value='$_legacyHistoryFolderKind' } or "
              "appProperties has { key='credpivot' and value='snapshot-metadata-v1' } or "
              "appProperties has { key='credpivot' and value='$_commitFolderKind' } or "
              "appProperties has { key='credpivot' and value='$_backupFolderKind' })",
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
          if (index == 0 && (_isVaultChild(item, folder, 'commits', _commitFolderKind) ||
              _isVaultChild(item, folder, 'backups', _backupFolderKind) ||
              _isLegacyHistoryFolder(item, folder))) folders.add(_id(item['id']));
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
    final input = await SyncCiphertext.create();
    try {
      final snapshot = await _drive(generation, session, 'GET', '/drive/v3/files/${version.snapshotId}',
          query: {'alt': 'media'}, limit: _maxSnapshot, outputFile: input);
      _expect(snapshot, {200}, failure: 'sync.errors.integrity');
      await _agent({'type': 'sync_check_compatibility', 'location': location,
        'head': version.head, 'remote_file': input.ticket, if (current) 'current': true});
      _check(generation);
    } finally { await input.dispose(); }
  }

  Future<Map<String, dynamic>> _manageStorage(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, Map<String, dynamic> args, {int? deleteAttempt}) async {
    final location = config['location'], folder = _id(config['folder_id']);
    if (args['location'] != location) throw error('sync.cleanup.changed');
    final selected = Map<String, dynamic>.from(args['selected'] as Map? ?? {});
    final status = await _agent({'type': 'sync_status'});
    final canDelete = status['connected'] == true && status['location'] == location && args['allow_delete'] == true;
    if (selected.isNotEmpty) {
      if (!canDelete) throw error('sync.cleanup.changed');
      await _agent({'type': 'sync_control_authorize'});
      _check(generation);
      _logStorageDelete(deleteAttempt, 'authorized');
    }
    _logStorageDelete(deleteAttempt, 'current_start');
    await _verifyFolder(generation, session, config);
    final tip = await _tip(generation, session, config);
    var verifiedTip = false;
    if (tip != null && canDelete) {
      try {
        await _verifyVaultChildren(generation, session, config, tip);
        await _verifyStorageVersion(generation, session, location, tip, current: true);
        verifiedTip = true;
        _logStorageDelete(deleteAttempt, 'current_verified');
      } on AgentException {
        if (selected.isNotEmpty) rethrow;
      } on PlatformException catch (problem) {
        if (selected.isNotEmpty || !const ['sync.errors.integrity', 'sync.cleanup.changed'].contains(problem.code)) rethrow;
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
    final rootId = _id(config['root_id']);
    _DriveVersion? initialVersion;
    if (selected.isEmpty && tip != null && !versions.containsKey(rootId) && files.any((file) {
      final properties = file['appProperties'];
      return properties is Map && properties['credpivot'] == 'snapshot-v1' && properties['slot'] == rootId;
    })) {
      // 删除检查可能已找到最近恢复点并停止遍历，首版仍可按预分配 ID 补读展示信息。
      try {
        initialVersion = await _readVersion(generation, session, config, rootId);
      } on PlatformException {
        _check(generation);
      }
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
      } else if (marker == 'commit-v1' || marker == 'version-v1' || _isLegacyHistoryFolder(file, folder)) {
        role = 'version';
      } else if (marker == _legacyBackupKind) {
        role = 'protected';
      } else if (_isVaultChild(file, folder, 'commits', _commitFolderKind) ||
          _isVaultChild(file, folder, 'backups', _backupFolderKind)) {
        role = 'version';
      } else if (genuineSnapshot && version?.snapshotId == id && version?.head['snapshot'] == 'snapshots/$name') {
        final published = version!;
        final protected = (match!.important || properties['protected_at'] != null) &&
            !_importantHistoryExpired(properties['protected_at'] ?? file['createdTime'], date.date);
        final checksum = file['sha256Checksum'];
        final verified = checksum == null || checksum == published.head['sha256'];
        role = !verified ? 'unknown' : protected ? 'protected' : id == recovery ? 'recovery' : 'history';
        eligible = id != recovery && !protected && verified;
        suggested = eligible && tip!.sequence - published.sequence >= retainedSnapshots;
      } else if (genuineSnapshot && parent == folder && version != null && version.metadataId != null && version.snapshotId != id) {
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
      final displayVersion = version ?? (slot == rootId ? initialVersion : null);
      final listedVersion = id == tip?.snapshotId ? tip : genuineSnapshot && displayVersion?.snapshotId == id &&
          displayVersion?.head['snapshot'] == 'snapshots/$name' &&
          (file['sha256Checksum'] == null || file['sha256Checksum'] == displayVersion?.head['sha256'])
          ? displayVersion : null;
      final row = <String, dynamic>{'id': id, 'name': name ?? id, 'role': role,
        'bytes': _storageBytes(file), 'time_ms': DateTime.tryParse(dateText)?.millisecondsSinceEpoch,
        if (listedVersion != null) ...{'sequence': listedVersion.sequence, 'revision': listedVersion.head['revision']},
        'deletable': removable, 'suggested': removable && suggested, 'token': token};
      rows.add(row);
      if (removable) deletable[id] = (row: row, version: version, important: match?.important == true, orphan: orphan);
    }
    if (selected.isEmpty) {
      final lineage = tip?.head['lineage'];
      return {'files': rows, 'unverified': canDelete && !verifiedTip && rows.isNotEmpty,
        if (verifiedTip && lineage is Map) 'recent_versions': lineage['recent']};
    }
    if (selected.entries.any((item) => item.value is! String || deletable[item.key]?.row['token'] != item.value)) {
      throw error('sync.cleanup.changed');
    }
    _logStorageDelete(deleteAttempt, 'selection_verified', count: selected.length);
    Future<void> checkTip() async {
      _check(generation);
      await _verifyFolder(generation, session, config);
      final current = await _tip(generation, session, config);
      if (tip == null || current == null || current.id != tip.id || current.snapshotId != tip.snapshotId ||
          current.metadataId != tip.metadataId || current.nextId != tip.nextId || !_sameHead(current.head, tip.head)) throw error('sync.cleanup.changed');
      await _verifyVaultChildren(generation, session, config, current);
    }
    bool sameVersion(_DriveVersion? fresh, _DriveVersion version) => fresh != null &&
        fresh.snapshotId == version.snapshotId && fresh.metadataId == version.metadataId && fresh.nextId == version.nextId &&
        fresh.previousId == version.previousId && fresh.sequence == version.sequence &&
        fresh.preservePrevious == version.preservePrevious && _sameHead(fresh.head, version.head);
    final verifiedVersions = <String>{if (tip != null) tip.id};
    for (final id in selected.keys) {
      _logStorageDelete(deleteAttempt, 'snapshot_start', file: id);
      final version = deletable[id]!.version;
      final fresh = await _readVersion(generation, session, config, version.id);
      if (!sameVersion(fresh, version)) throw error('sync.cleanup.changed');
      await _verifyCommitPlacement(generation, session, config, version.id, version.sequence,
          revision: version.head['revision'] as String);
      if (verifiedVersions.add(version.id)) await _verifyStorageVersion(generation, session, location, version);
      _logStorageDelete(deleteAttempt, 'snapshot_verified', file: id);
    }
    var deleted = 0;
    // 同批选择孤立文件和占据其提交位置的历史快照时，先回收孤立文件。
    final deletionOrder = [...selected.keys.where((id) => deletable[id]!.orphan),
      ...selected.keys.where((id) => !deletable[id]!.orphan)];
    for (final id in deletionOrder) {
      final item = deletable[id]!;
      _logStorageDelete(deleteAttempt, 'file_start', file: id);
      if (!item.orphan) {
        final result = await _deleteOldSnapshot(generation, session, config, item.version,
            important: item.important, beforeDelete: checkTip, deleteAttempt: deleteAttempt);
        if (result != _SnapshotPrune.deleted) throw error('sync.cleanup.changed');
      } else {
        await checkTip();
        if (!sameVersion(await _readVersion(generation, session, config, item.version.id), item.version)) {
          throw error('sync.cleanup.changed');
        }
        final path = '/drive/v3/files/$id';
        final reply = await _drive(generation, session, 'GET', path, query: {'fields': '$_snapshotFields,modifiedTime'});
        _logStorageDelete(deleteAttempt, 'file_metadata', file: id, status: reply.status);
        _expect(reply, {200}, failure: 'sync.cleanup.changed');
        final original = byId[id]!, observed = reply.object;
        if (observed['id'] != id || observed['ownedByMe'] != true || observed['trashed'] != false ||
            observed['name'] != original['name'] || observed['mimeType'] != original['mimeType'] ||
            _parent(observed) != folder || observed['modifiedTime'] != original['modifiedTime'] ||
            observed['sha256Checksum'] != original['sha256Checksum'] ||
            !_sameHead(observed['appProperties'] as Map?, original['appProperties'] as Map?)) {
          throw error('sync.cleanup.changed');
        }
        final metadata = _id((observed['appProperties'] as Map)['metadata']);
        final backups = _id(config['_backup_folder_id']);
        await _verifySnapshotMetadata(generation, session, backups, metadata, id, item.version.id, null);
        final removed = await _drive(generation, session, 'DELETE', path);
        _logStorageDelete(deleteAttempt, 'delete_response', file: id, status: removed.status);
        _expect(removed, {200, 204, 404}, failure: 'sync.cleanup.changed');
        await _deleteSnapshotMetadata(generation, session, backups, metadata, id, item.version.id, deleteAttempt: deleteAttempt);
      }
      deleted++;
      _logStorageDelete(deleteAttempt, 'file_done', file: id);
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
    await _verifyVaultChildren(generation, session, config, tip);
    await _prunePublishedSnapshots(generation, session, config, tip);
    if (config['_legacy_layout'] != true) await _cleanupUnpublishedSnapshots(generation, session, config, tip);
    return {'completed': true};
  }

  Future<void> _prunePublishedSnapshots(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, _DriveVersion tip) async {
    final location = config['location'] as String;
    final limit = tip.sequence - retainedSnapshots;
    final previousCleanup = _prunedThrough;
    final cached = previousCleanup?.location == location ? previousCleanup : null;
    var prunedThrough = cached?.sequence ?? 0;
    final deferred = <String, _DriveVersion>{...?cached?.deferred};
    var cursor = cached?.cursor;
    var important = cursor != null && cached!.cursorImportant;
    final sweepLimit = cursor == null ? limit : min(cached!.sweepLimit, limit);
    if (sweepLimit > prunedThrough) {
      cursor ??= tip;
      // 提交记录持续累积。每轮只走一段历史，避免冷启动后占用整次同步。
      for (var inspected = 0; inspected < 24; inspected++) {
        final version = cursor;
        if (version == null || version.sequence <= prunedThrough) {
          cursor = null;
          break;
        }
        if (version.sequence <= sweepLimit) {
          final result = await _deleteOldSnapshot(generation, session, config, version, important: important);
          if (result == _SnapshotPrune.retained) {
            deferred[version.snapshotId] = version;
          }
        }
        final previousId = version.previousId;
        if (previousId == null) {
          cursor = null;
          break;
        }
        final previous = await _readVersion(generation, session, config, previousId);
        if (previous == null || !_linked(previous, version)) throw error('sync.cleanup.incomplete');
        important = version.preservePrevious;
        cursor = previous;
      }
      if (cursor == null) prunedThrough = sweepLimit;
    }
    // 重查被保护的快照，到期后清理，无须重新遍历已处理的版本。
    for (final version in deferred.values.where((version) => version.sequence <= prunedThrough).take(16).toList()) {
      final result = await _deleteOldSnapshot(generation, session, config, version, important: true);
      deferred.remove(version.snapshotId);
      if (result == _SnapshotPrune.retained) deferred[version.snapshotId] = version;
    }
    _prunedThrough = (location: location, sequence: prunedThrough, deferred: deferred,
      cursor: cursor, cursorImportant: important, sweepLimit: sweepLimit);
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

  Future<void> _cleanupUnpublishedSnapshots(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, _DriveVersion tip) async {
    final folder = _id(config['folder_id']), backups = _id(config['_backup_folder_id']);
    final versions = <String, _DriveVersion?>{tip.id: tip};
    final snapshots = <String, ({String slot, String metadata, String name})>{};
    final metadata = <String, ({String slot, String snapshot})>{};
    String? page;
    final pages = <String>{};
    do {
      final reply = await _drive(generation, session, 'GET', '/drive/v3/files', query: {
        'q': "('$folder' in parents or '$backups' in parents) and trashed = false and ("
            "appProperties has { key='credpivot' and value='snapshot-v1' } or "
            "appProperties has { key='credpivot' and value='snapshot-metadata-v1' })",
        'fields': 'nextPageToken,incompleteSearch,files($_snapshotFields)',
        'pageSize': '100',
        if (page != null) 'pageToken': page,
      });
      _expect(reply, {200}, failure: 'sync.cleanup.incomplete');
      final result = reply.object, files = reply.object['files'] ?? const [];
      if (result['incompleteSearch'] == true || files is! List) throw error('sync.cleanup.incomplete');
      for (final file in files.whereType<Map<String, dynamic>>()) {
        final properties = file['appProperties'], name = file['name'];
        if (file['ownedByMe'] != true || file['trashed'] != false ||
            properties is! Map || name is! String) continue;
        final id = _id(file['id']), slot = _id(properties['slot']);
        if (!versions.containsKey(slot)) versions[slot] = await _readVersion(generation, session, config, slot);
        // 后继位置已经被另一份快照占据时，待发布内容才可以回收。
        final published = versions[slot];
        if (published == null || published.sequence > tip.sequence) continue;
        if (_parent(file) == folder && properties['credpivot'] == 'snapshot-v1' && file['mimeType'] == 'application/octet-stream' &&
            _snapshotPath.hasMatch('snapshots/$name') && published.snapshotId != id &&
            published.head['snapshot'] != 'snapshots/$name') {
          snapshots[id] = (slot: slot, metadata: _id(properties['metadata']), name: name);
        } else if (_parent(file) == backups && properties['credpivot'] == 'snapshot-metadata-v1' && file['mimeType'] == 'application/json' &&
            published.metadataId != id && published.snapshotId != properties['snapshot']) {
          metadata[id] = (slot: slot, snapshot: _id(properties['snapshot']));
        }
      }
      page = result['nextPageToken'] as String?;
      if (page != null && !pages.add(page)) throw error('sync.cleanup.incomplete');
    } while (page != null);
    for (final item in snapshots.entries) {
      final id = item.key, candidate = item.value;
      final path = '/drive/v3/files/$id';
      final reply = await _drive(generation, session, 'GET', path, query: {'fields': _snapshotFields});
      if (reply.status == 404) continue;
      _expect(reply, {200}, failure: 'sync.cleanup.incomplete');
      final file = reply.object, properties = reply.object['appProperties'];
      if (file['id'] != id || file['name'] != candidate.name || _parent(file) != folder ||
          file['ownedByMe'] != true || file['trashed'] != false || file['mimeType'] != 'application/octet-stream' ||
          properties is! Map || properties['credpivot'] != 'snapshot-v1' || properties['slot'] != candidate.slot ||
          properties['metadata'] != candidate.metadata) continue;
      final removed = await _drive(generation, session, 'DELETE', path);
      _expect(removed, {200, 204, 404}, failure: 'sync.cleanup.incomplete');
    }
    for (final item in metadata.entries) {
      final candidate = item.value;
      final snapshot = await _drive(generation, session, 'GET', '/drive/v3/files/${candidate.snapshot}',
          query: {'fields': 'id'});
      if (snapshot.status == 404) {
        await _deleteSnapshotMetadata(generation, session, backups, item.key, candidate.snapshot, candidate.slot);
      } else {
        _expect(snapshot, {200}, failure: 'sync.cleanup.incomplete');
      }
    }
  }

  Future<_SnapshotPrune> _deleteOldSnapshot(int generation, GoogleDriveConnection session,
      Map<String, dynamic> config, _DriveVersion version, {required bool important, Future<void> Function()? beforeDelete,
      int? deleteAttempt}) async {
    final folder = _id(config['folder_id']);
    final metadata = version.metadataId;
    final backups = metadata == null ? null : _id(config['_backup_folder_id']);
    final snapshot = version.head['snapshot'];
    if (snapshot is! String || !_snapshotPath.hasMatch(snapshot)) throw error('sync.cleanup.incomplete');
    final path = '/drive/v3/files/${version.snapshotId}';
    final reply = await _drive(generation, session, 'GET', path, query: {'fields': _snapshotFields});
    _logStorageDelete(deleteAttempt, 'file_metadata', file: version.snapshotId, status: reply.status);
    if (reply.status == 404) {
      await beforeDelete?.call();
      if (backups != null && metadata != null) {
        await _deleteSnapshotMetadata(generation, session, backups, metadata, version.snapshotId, version.id,
            head: version.head, deleteAttempt: deleteAttempt);
      }
      return _SnapshotPrune.skipped;
    }
    _expect(reply, {200}, failure: 'sync.cleanup.incomplete');
    final file = reply.object;
    final parent = _parent(file);
    if (file['id'] != version.snapshotId || file['ownedByMe'] != true || file['trashed'] != false || parent == null) return _SnapshotPrune.skipped;
    final properties = file['appProperties'];
    if (properties is! Map || properties['credpivot'] != 'snapshot-v1' ||
        properties['slot'] != version.id || properties['metadata'] != version.metadataId) return _SnapshotPrune.skipped;
    if (!await _snapshotParentAllowed(generation, session, folder, parent, legacy: metadata == null)) {
      return _SnapshotPrune.skipped;
    }
    final protectedAt = properties['protected_at'];
    if ((important || protectedAt != null) && !_importantHistoryExpired(protectedAt ?? file['createdTime'], reply.date)) {
      return _SnapshotPrune.retained;
    }
    if (file['name'] != snapshot.split('/').last || file['mimeType'] != 'application/octet-stream') {
      throw error('sync.cleanup.incomplete');
    }
    var checksum = file['sha256Checksum'];
    if (checksum == null) {
      final content = await _drive(generation, session, 'GET', path,
          query: {'alt': 'media'}, limit: _maxSnapshot, digest: true);
      if (content.status == 404) return _SnapshotPrune.skipped;
      _expect(content, {200}, failure: 'sync.cleanup.incomplete');
      checksum = content.digest;
    }
    if (checksum != version.head['sha256']) throw error('sync.cleanup.incomplete');
    if (backups != null && metadata != null) {
      await _verifySnapshotMetadata(generation, session, backups, metadata, version.snapshotId, version.id, version.head);
    }
    await beforeDelete?.call();
    final removed = await _drive(generation, session, 'DELETE', path);
    _logStorageDelete(deleteAttempt, 'delete_response', file: version.snapshotId, status: removed.status);
    _expect(removed, {200, 204, 404}, failure: 'sync.cleanup.incomplete');
    if (backups != null && metadata != null) {
      await _deleteSnapshotMetadata(generation, session, backups, metadata, version.snapshotId, version.id,
          head: version.head, deleteAttempt: deleteAttempt);
    }
    return _SnapshotPrune.deleted;
  }

  Future<Map<String, dynamic>> invoke(String method, Map<String, dynamic> settings,
      [Map<String, dynamic>? arguments]) {
    final run = arguments?['cleanup_meter'];
    if (method == 'webdavCleanup' && Platform.isMacOS && run is int && run > 0) {
      return runZoned(() => _invoke(method,settings,arguments),zoneValues:{_cleanupScope: run});
    }
    return _invoke(method,settings,arguments);
  }

  Future<Map<String, dynamic>> _invoke(String method, Map<String, dynamic> settings,
      Map<String, dynamic>? arguments) async {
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
    if (method == 'webdavStorage') {
      final count = (args['selected'] as Map?)?.length ?? 0;
      final attempt = kDebugMode && count > 0 ? ++_storageDeleteAttempt : null;
      _logStorageDelete(attempt, 'start', count: count);
      try {
        final session = await _configuredConnection(generation, settings);
        final storage = await _manageStorage(generation, session, settings, args, deleteAttempt: attempt);
        _logStorageDelete(attempt, 'done', count: storage['deleted'] as int?);
        return storage;
      } catch (problem) {
        final code = switch (problem) {
          PlatformException() => problem.code,
          AgentException() => problem.code,
          _ => 'other',
        };
        _logStorageDelete(attempt, 'failed', code: code);
        rethrow;
      }
    }
    final bootstrap = method == 'webdavBootstrapRead';
    final config = bootstrap ? args : settings;
    final compatibilityOnly = method == 'webdavRead' && (args['head_only'] == true || args['compatibility_only'] == true);
    if (compatibilityOnly) {
      if(args['head_only']==true && args['expected_location']!=null && args['expected_location']!=config['location'])
        throw error('sync.errors.configuration');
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
        return _read(generation, session, config, args, bootstrap: bootstrap);
      case 'webdavProbe':
        await _verifyFolder(generation, session, config);
        return {'ok': true};
      case 'webdavPublish':
        return _publish(generation, session, config, args);
      case 'webdavCleanup':
        return _cleanup(generation, session, config, args);
      default:
        throw error('sync.errors.operation');
    }
  }
}
