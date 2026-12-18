// Closed set of native public-client providers. No client secret or arbitrary endpoint.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'sync_ciphertext.dart';

enum RemoteChannel { dropbox, cloudkit, onedrive }

final class CloudProblem implements Exception {
  const CloudProblem(this.code);
  final String code;
  @override
  String toString() => 'CloudProblem($code)';
}

Never cloudFail(String code) => throw CloudProblem(code);
const maxCloudBlob = 64 * 1024 * 1024, maxCloudHead = 65536;
String cloudDigest(List<int> bytes) => sha256.convert(bytes).toString();
String localBinding(RemoteChannel c, String app, String owner) =>
    cloudDigest(utf8.encode('credpivot:cloud:v1:${c.name}:$app:$owner'));

final class CloudReply {
  CloudReply(this.status, this.headers, this.bytes, {this.digest, this.transferredBytes});
  final String? digest;
  final int? transferredBytes;
  int get size => transferredBytes ?? bytes.length;
  final int status;
  final Map<String, String> headers;
  final Uint8List bytes;
  Map<String, dynamic> object() {
    try {
      final o = jsonDecode(utf8.decode(bytes));
      if (o is Map<String, dynamic>) return o;
    } catch (_) {}
    return cloudFail('integrity');
  }
}

// No producer runs before HTTP subscribes. Cleanup also closes a paused file reader.
final class _CloudFileRequest extends http.BaseRequest with http.Abortable {
  _CloudFileRequest(super.method, super.url, this.file, this.abortTrigger, this.check);
  final SyncCiphertext file;
  final void Function() check;
  @override
  final Future<void> abortTrigger;
  StreamIterator<List<int>>? _reader;
  Future<void>? _closing;
  bool _closed = false;
  bool verified = false;

  @override
  http.ByteStream finalize() {
    super.finalize();
    return http.ByteStream(_body());
  }

  Stream<List<int>> _body() async* {
    if (_closed) throw http.RequestAbortedException(url);
    check();
    final reader = _reader = StreamIterator(file.openRead());
    try {
      while (await reader.moveNext()) {
        if (_closed) throw http.RequestAbortedException(url);
        check();
        yield reader.current;
      }
      check();
      verified = true;
    } finally { await close(); }
  }

  Future<void> close() {
    _closed = true;
    return _closing ??= _reader?.cancel() ?? Future<void>.value();
  }
}

/// Owns one operation's HTTP client. No automatic redirects, retries, URL/error logging, or unbounded bodies.
class CloudWire {
  CloudWire([http.Client? client]) : client = client ?? http.Client();
  final http.Client client;
  final _closed = Completer<void>();
  bool get closed => _closed.isCompleted;
  void close() {
    if (!closed) {
      _closed.complete();
      client.close();
    }
  }

  Future<CloudReply> req(String method, Uri uri,
      {Map<String, String> headers = const {},
      List<int>? body,
      SyncCiphertext? bodyFile,
      SyncCiphertext? outputFile,
      bool digest = false,
      int limit = maxCloudHead,
      bool write = false,
      Future<void> Function()? guard}) async {
    if (closed ||
        uri.scheme != 'https' ||
        uri.userInfo.isNotEmpty ||
        uri.hasFragment ||
        uri.hasPort) cloudFail('cancelled');
    final abort = Completer<void>();
    final timer = Timer(const Duration(seconds: 40), () {
      if (!abort.isCompleted) abort.complete();
    });
    _closed.future.then((_) {
      if (!abort.isCompleted) abort.complete();
    });
    bool sent = false;
    _CloudFileRequest? fileRequest;
    Future<CloudReply> perform() async {
      if (bodyFile != null && body != null) cloudFail('integrity');
      final http.BaseRequest r = bodyFile == null
          ? http.AbortableRequest(method, uri, abortTrigger: abort.future)
          : (fileRequest = _CloudFileRequest(method, uri, bodyFile, abort.future, () {
              if (abort.isCompleted || closed) cloudFail('cancelled');
            }));
      r.followRedirects = false;
      r.maxRedirects = 0;
      r.headers.addAll(headers);
      if (body != null) (r as http.Request).bodyBytes = body;
      int? fileLength;
      if (bodyFile != null) {
        fileLength = bodyFile.bytes;
        if (fileLength == null || fileLength == 0 || fileLength > maxCloudBlob || bodyFile.sha256Hex == null) cloudFail('size');
        r.contentLength = fileLength;
      }
      if (guard != null) await guard();
      if (abort.isCompleted || closed) cloudFail('cancelled');
      sent = true;
      final response = await client.send(r);
      if (bodyFile != null && response.statusCode >= 200 && response.statusCode < 300 &&
          fileRequest?.verified != true) cloudFail('integrity');
      final ceiling = response.statusCode >= 200 && response.statusCode < 300
          ? limit
          : maxCloudHead;
      if ((response.contentLength ?? 0) > ceiling) cloudFail('size');
      if (response.statusCode >= 200 && response.statusCode < 300 && (outputFile != null || digest)) {
        if (outputFile != null && await File(outputFile.path).length() != 0) cloudFail('integrity');
        final copied = await SyncCiphertext.consume(response.stream.map((chunk) {
          if (abort.isCompleted || closed) cloudFail('cancelled'); return chunk;
        }), outputFile: outputFile, limit: ceiling, ciphertext: false);
        return CloudReply(response.statusCode, response.headers, Uint8List(0),
            digest: copied.sha256, transferredBytes: copied.bytes);
      }
      final b = BytesBuilder(copy: false);
      await for (final c in response.stream) {
        if (abort.isCompleted || closed) cloudFail('cancelled');
        if (c.length > ceiling - b.length) cloudFail('size');
        b.add(c);
      }
      return CloudReply(response.statusCode, response.headers, b.takeBytes());
    }

    try {
      return await Future.any([
        perform(),
        abort.future.then<CloudReply>((_) => cloudFail(closed
            ? 'cancelled'
            : write && sent
                ? 'uncertain'
                : 'network'))
      ]);
    } on CloudProblem {
      rethrow;
    } catch (_) {
      cloudFail(write && sent ? 'uncertain' : 'network');
    } finally {
      timer.cancel();
      if (!abort.isCompleted) abort.complete();
      await fileRequest?.close();
    }
  }
}

void statusOk(CloudReply r, {bool write = false}) {
  if (r.status >= 200 && r.status < 300) return;
  if (r.status == 401 || r.status == 403) cloudFail('denied');
  if (r.status == 409 || r.status == 412) cloudFail('conflict');
  cloudFail(write && r.status >= 500 ? 'uncertain' : 'network');
}

final class CloudTokens {
  CloudTokens(this.access, this.refresh);
  final String access, refresh;
  @override
  String toString() => 'CloudTokens([redacted])';
  static CloudTokens parse(Map m, [String? prior]) {
    final a = m['access_token'],
        r = m['refresh_token'] ?? prior,
        t = m['token_type'];
    if (t is! String ||
        t.toLowerCase() != 'bearer' ||
        !safeToken(a) ||
        !safeToken(r)) cloudFail('auth');
    return CloudTokens(a as String, r as String);
  }

  static bool safeToken(Object? s) =>
      s is String &&
      s.isNotEmpty &&
      s.length <= 16384 &&
      !s.contains(RegExp(r'[\s\x00-\x1f\x7f]'));
}

final class PublicClient {
  PublicClient(this.channel, this.id) {
    if (channel == RemoteChannel.cloudkit ||
        !RegExp(channel == RemoteChannel.dropbox
                ? r'^[A-Za-z0-9_-]{6,80}$'
                : r'^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$')
            .hasMatch(id)) cloudFail('client');
  }
  final RemoteChannel channel;
  final String id;
  bool get db => channel == RemoteChannel.dropbox;
  String get scopes => db
      ? 'account_info.read files.metadata.read files.content.read files.content.write'
      : 'offline_access Files.ReadWrite.AppFolder';
  int get port => db ? 47831 : 47832;
  String get callback => '/credpivot/${channel.name}/callback';
  Uri get redirect =>
      Uri(scheme: 'http', host: '127.0.0.1', port: port, path: callback);
  Uri authorization(String state, String verifier) => Uri.https(
          db ? 'www.dropbox.com' : 'login.microsoftonline.com',
          db ? '/oauth2/authorize' : '/consumers/oauth2/v2.0/authorize', {
        'response_type': 'code',
        'client_id': id,
        'redirect_uri': redirect.toString(),
        'scope': scopes,
        'state': state,
        'code_challenge_method': 'S256',
        'code_challenge': base64Url
            .encode(sha256.convert(ascii.encode(verifier)).bytes)
            .replaceAll('=', ''),
        if (db) 'token_access_type': 'offline',
        if (!db) 'response_mode': 'query'
      });
  static String nonce(int n) {
    final rng = Random.secure();
    return base64Url
        .encode(List.generate(n, (_) => rng.nextInt(256)))
        .replaceAll('=', '');
  }

  Future<CloudTokens> _exchange(CloudWire wire, Map<String, String> fields,
      [String? prior]) async {
    final url = db
        ? Uri.https('api.dropboxapi.com', '/oauth2/token')
        : Uri.https(
            'login.microsoftonline.com', '/consumers/oauth2/v2.0/token');
    final r = await wire.req('POST', url,
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: utf8
            .encode(Uri(queryParameters: {'client_id': id, ...fields}).query));
    if (r.status != 200) cloudFail('auth');
    return CloudTokens.parse(r.object(), prior);
  }

  Future<CloudTokens> renew(CloudWire wire, String refresh) => _exchange(
      wire, {'grant_type': 'refresh_token', 'refresh_token': refresh}, refresh);
  String? callbackCode(Uri uri, String method, String host, String state) {
    if (method != 'GET' ||
        host != '127.0.0.1:$port' ||
        uri.path != callback ||
        uri.hasFragment ||
        uri.hasAuthority ||
        uri.queryParametersAll.values.any((v) => v.length != 1) ||
        uri.queryParameters['state'] != state) return null;
    if (uri.queryParameters.containsKey('error')) cloudFail('auth');
    final code = uri.queryParameters['code'];
    return CloudTokens.safeToken(code) ? code : null;
  }

  /// Exclusive bind before opening the system browser. Another process cannot own this port while we accept the response.
  Future<CloudTokens> authorize(
      CloudWire wire, Future<bool> Function(Uri) open) async {
    final v = nonce(64), state = nonce(32);
    final HttpServer server;
    try {
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, port,
          shared: false);
    } catch (_) {
      cloudFail('callback');
    }
    final answer = Completer<String>();
    final sub = server.listen((r) async {
      String? code;
      bool denied = false;
      try {
        code =
            callbackCode(r.uri, r.method, r.headers.value('host') ?? '', state);
      } on CloudProblem {
        denied = true;
      }
      try {
        r.response.statusCode = code != null || denied ? 200 : 400;
        r.response.headers.set('Cache-Control', 'no-store');
        r.response.headers.set('Referrer-Policy', 'no-referrer');
        r.response.headers.set('Content-Security-Policy', "default-src 'none'");
        r.response.write(code != null
            ? 'Return to CredPivot.'
            : 'No authorization accepted.');
        await r.response.close();
      } catch (_) {}
      if (!answer.isCompleted) {
        if (code != null) {
          answer.complete(code);
        } else if (denied) {
          answer.completeError(const CloudProblem('auth'));
        }
      }
    });
    try {
      if (!await open(authorization(state, v))) cloudFail('browser');
      final code = await Future.any([
        answer.future,
        wire._closed.future.then<String>((_) => cloudFail('cancelled'))
      ]).timeout(const Duration(minutes: 3),
          onTimeout: () => cloudFail('auth'));
      return await _exchange(wire, {
        'grant_type': 'authorization_code',
        'redirect_uri': redirect.toString(),
        'code': code,
        'code_verifier': v
      });
    } finally {
      await server.close(force: true);
      await sub.cancel();
    }
  }
}

final class RevisionObject {
  RevisionObject(this.bytes, this.revision, {String? digest, this.transferredBytes}) : _digest = digest;
  final Uint8List bytes;
  final String revision;
  final String? _digest;
  final int? transferredBytes;
  int get size => transferredBytes ?? bytes.length;
  String get digest => _digest ?? cloudDigest(bytes);
}

abstract interface class RevisionStore {
  Future<RevisionObject?> get(String key, int limit, {SyncCiphertext? outputFile, bool digest = false});
  Future<void> put(String key, Uint8List bytes, String? expected,
      Future<void> Function() guard, {SyncCiphertext? bodyFile});
}

void checkKey(String key) {
  if (key != 'head.json' &&
      !RegExp(r'^snapshots/credpivot_[a-zA-Z0-9_-]{1,140}\.ovb$')
          .hasMatch(key) &&
      !RegExp(r'^history/protected/v1/[a-f0-9]{64}/(head\.json|snapshot\.ovb)$')
          .hasMatch(key)) cloudFail('integrity');
}

final class DropboxStore implements RevisionStore {
  DropboxStore(this.wire, this.token);
  final CloudWire wire;
  final String token;
  Map<String, String> get headers => {'Authorization': 'Bearer $token'};
  Future<String> owner() async {
    final r = await wire.req(
        'POST', Uri.https('api.dropboxapi.com', '/2/users/get_current_account'),
        headers: headers);
    statusOk(r);
    final id = r.object()['account_id'];
    if (id is! String || !RegExp(r'^dbid:[A-Za-z0-9_-]{4,128}$').hasMatch(id))
      cloudFail('identity');
    return id;
  }

  // Flat ASCII names inside App Folder: no implicit folder creation, listing permission or casing collisions for protocol UUIDs.
  static String name(String key) {
    checkKey(key);
    return '/cp-v1-' +
        cloudDigest(ascii.encode(key)) +
        (key.endsWith('.json') ? '.json' : '.ovb');
  }

  static bool revision(Object? v) =>
      v is String && RegExp(r'^[a-fA-F0-9]{9,128}$').hasMatch(v);
  @override
  Future<RevisionObject?> get(String key, int limit, {SyncCiphertext? outputFile, bool digest = false}) async {
    final p = name(key);
    if ((outputFile != null || digest) && !key.endsWith('.ovb')) cloudFail('integrity');
    final r = await wire.req(
        'POST', Uri.https('content.dropboxapi.com', '/2/files/download'),
        headers: {
          ...headers,
          'Dropbox-API-Arg': jsonEncode({'path': p})
        },
        limit: limit, outputFile: outputFile, digest: digest);
    if (r.status == 409) {
      final e = r.object()['error'];
      if (e is Map &&
          e['.tag'] == 'path' &&
          e['path'] is Map &&
          e['path']['.tag'] == 'not_found') return null;
      cloudFail('denied');
    }
    statusOk(r);
    Map m;
    try {
      m = jsonDecode(r.headers['dropbox-api-result'] ?? '') as Map;
    } catch (_) {
      cloudFail('integrity');
    }
    if (m['path_lower'] != p ||
        !revision(m['rev']) ||
        m['size'] != r.size) cloudFail('integrity');
    return RevisionObject(r.bytes, m['rev'] as String, digest: r.digest, transferredBytes: r.transferredBytes);
  }

  @override
  Future<void> put(String key, Uint8List bytes, String? expected,
      Future<void> Function() guard, {SyncCiphertext? bodyFile}) async {
    if (expected != null && !revision(expected)) cloudFail('integrity');
    if (bodyFile != null && (bytes.isNotEmpty || !key.endsWith('.ovb'))) cloudFail('integrity');
    final size = bodyFile == null ? bytes.length : bodyFile.bytes;
    if (size == null || size <= 0 || size > maxCloudBlob) cloudFail('size');
    final p = name(key);
    final r = await wire.req(
        'POST', Uri.https('content.dropboxapi.com', '/2/files/upload'),
        write: true,
        guard: guard,
        headers: {
          ...headers,
          'Content-Type': 'application/octet-stream',
          'Dropbox-API-Arg': jsonEncode({
            'path': p,
            'mode': expected == null
                ? 'add'
                : {'.tag': 'update', 'update': expected},
            'autorename': false,
            'strict_conflict': true,
            'mute': true
          })
        },
        body: bodyFile == null ? bytes : null, bodyFile: bodyFile);
    if (r.status == 409) {
      final e = r.object()['error'];
      if (e is Map && e['.tag'] == 'path') {
        final p = e['path'],
            reason = e['reason'] ?? (p is Map ? p['reason'] ?? p : null);
        if (reason is Map && reason['.tag'] == 'conflict')
          cloudFail('conflict');
      }
      cloudFail('denied');
    }
    statusOk(r, write: true);
    final m = r.object();
    if (m['path_lower'] != p ||
        !revision(m['rev']) ||
        m['size'] != size) cloudFail('uncertain');
  }
}
