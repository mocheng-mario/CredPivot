import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:aws_common/aws_common.dart' show AWSCredentials, AWSHttpMethod;
import 'package:crypto/crypto.dart' show Digest, sha256;
import 'package:http/http.dart' as http;

import 'sign_s3_headers.dart';

typedef S3SnapshotWriter = Future<void> Function(int offset, List<int> bytes);

/// Metadata and a bounded reader supplied by the owner of the verified ciphertext.
final class S3SnapshotSource {
  const S3SnapshotSource({required this.bytes, required this.sha256Hex, required this.openRead});
  final int bytes;
  final String sha256Hex;
  final Stream<List<int>> Function() openRead;
}

final class _S3DigestSink implements Sink<Digest> {
  String? value;
  @override
  void add(Digest digest) { value = digest.toString(); }
  @override
  void close() {}
}

// Keep the file lazy until HTTP subscribes, and cancel it independently of socket cleanup.
final class _S3FileRequest extends http.BaseRequest with http.Abortable {
  _S3FileRequest(super.method, super.url, this.file, this.abortTrigger, this.check);
  final S3SnapshotSource file;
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
    final digest = _S3DigestSink(), hash = sha256.startChunkedConversion(digest);
    var bytes = 0, hashClosed = false;
    try {
      while (await reader.moveNext()) {
        if (_closed) throw http.RequestAbortedException(url);
        check();
        final chunk = reader.current;
        if (chunk.length > file.bytes - bytes) _fail(S3Failure.invalidObject);
        hash.add(chunk); bytes += chunk.length;
        yield chunk;
      }
      hash.close(); hashClosed = true;
      if (bytes != file.bytes || digest.value != file.sha256Hex) _fail(S3Failure.invalidObject);
      check(); verified = true;
    } finally { if (!hashClosed) hash.close(); await close(); }
  }

  Future<void> close() {
    _closed = true;
    return _closing ??= _reader?.cancel() ?? Future<void>.value();
  }
}

enum S3Failure {
  configuration,
  credentials,
  forbidden,
  conflict,
  missingSnapshot,
  invalidObject,
  tooLarge,
  unavailable,
  writeUnconfirmed,
  protectedHistory,
  cancelled,
}

/// Never includes credentials, request/response bodies, or authorization headers.
final class S3SyncException implements Exception {
  const S3SyncException(this.code);
  final S3Failure code;
  @override
  String toString() => 'S3SyncException: ${code.name}';
}

Never _fail(S3Failure code) => throw S3SyncException(code);

final _snapshotName = RegExp(r'^snapshots/credpivot_[A-Za-z0-9_-]+\.ovb$');
final _digest = RegExp(r'^[a-f0-9]{64}$');
final _etag = RegExp(r'^"[\x21\x23-\x7e]{1,200}"$');

/// Closed channel list. Never accepts an endpoint URL or redirects credentials.
final class AwsS3Target {
  AwsS3Target({
    this.channel = 'aws',
    this.accountId,
    required this.region,
    required this.bucket,
    required this.prefix,
  }) {
    final validChannel = switch (channel) {
      'aws' =>
        accountId == null &&
            RegExp(
              r'^(us|eu|ap|sa|ca|me|af|il|mx)-[a-z]+-[1-9][0-9]?$',
            ).hasMatch(region),
      'r2' =>
        region == 'auto' &&
            RegExp(r'^[a-f0-9]{32}$').hasMatch(accountId ?? '') &&
            !bucket.contains('.'),
      _ => false,
    };
    if (!validChannel ||
        bucket.length < 3 ||
        bucket.length > 63 ||
        !RegExp(r'^[a-z0-9][a-z0-9.-]*[a-z0-9]$').hasMatch(bucket) ||
        bucket.contains('..') ||
        RegExp(r'^\d+\.\d+\.\d+\.\d+$').hasMatch(bucket) ||
        prefix.isEmpty ||
        prefix.length > 720 ||
        prefix
            .split('/')
            .any(
              (s) =>
                  s == '.' ||
                  s == '..' ||
                  !RegExp(r'^[A-Za-z0-9._-]+$').hasMatch(s),
            )) {
      _fail(S3Failure.configuration);
    }
  }
  final String channel, region, bucket, prefix;
  final String? accountId;
  String get location => sha256
      .convert(
        utf8.encode(
          'credpivot:s3:$channel:${accountId == null ? region : '$accountId:$region'}:$bucket:$prefix',
        ),
      )
      .toString();
  // A regional path-style endpoint also supports dotted bucket names with normal HTTPS.
  Uri _object(String key) => Uri.https(
    channel == 'aws'
        ? 's3.$region.amazonaws.com'
        : '$accountId.r2.cloudflarestorage.com',
    '/$bucket/$prefix/$key',
  );
}

final class _HeadRef {
  _HeadRef(this.snapshot, this.hash);
  final String snapshot, hash;
}

_HeadRef _reference(Uint8List bytes) {
  if (bytes.isEmpty || bytes.length > AwsS3VaultStore.maxHeadBytes)
    _fail(S3Failure.invalidObject);
  Object? obj;
  try {
    obj = jsonDecode(utf8.decode(bytes));
  } on FormatException {
    _fail(S3Failure.invalidObject);
  }
  if (obj is! Map<String, dynamic>) _fail(S3Failure.invalidObject);
  final path = obj['snapshot'], hash = obj['sha256'], mac = obj['mac'];
  if (obj['format'] != 'credpivot-sync' ||
      path is! String ||
      path.length > 180 ||
      !_snapshotName.hasMatch(path) ||
      hash is! String ||
      !_digest.hasMatch(hash) ||
      mac is! String ||
      !_digest.hasMatch(mac))
    _fail(S3Failure.invalidObject);
  return _HeadRef(path, hash);
}

/// An object-store observation, *not* a verified vault head. Rust must authenticate it.
final class S3HeadObservation {
  S3HeadObservation._(this._store, this.bytes, this.etag);
  final Object _store;
  final Uint8List? bytes;
  final String? etag;
  bool get isMissing => bytes == null;
}

/// Revalidate the current unlocked vault, pending plan and exact expected/proposed
/// heads with the Agent. Throw to stop. The store never creates a plan or acknowledges one.
typedef S3PublishGuard =
    Future<void> Function(S3HeadObservation expected, Uint8List preparedHead);

final class _Reply {
  _Reply(this.status, this.etag, this.errorCode, this.body, {this.digest, this.bytes = 0});
  final String? digest;
  final int bytes;
  final int status;
  final String? etag, errorCode;
  final Uint8List body;
}

final class AwsS3VaultStore {
  AwsS3VaultStore({
    required this.target,
    required Future<AWSCredentials> Function() credentials,
    http.Client? client,
    DateTime Function()? clock,
    this.timeout = const Duration(seconds: 35),
  }) : _credentials = credentials,
       _client = client ?? http.Client(),
       _now = clock ?? DateTime.now;

  static const maxSnapshotBytes =
      64 * 1024 * 1024; // Rust sync::MAX_SYNC_BYTES, not the file picker.
  static const maxHeadBytes = 64 * 1024;
  static const _errorBytes = 16 * 1024;
  final AwsS3Target target;
  final Future<AWSCredentials> Function() _credentials;
  final http.Client _client;
  final DateTime Function() _now;
  final Duration timeout;
  final Object _identity = Object();
  int _epoch = 0;
  bool _closed = false;
  final Set<Completer<void>> _inflight = {};

  /// Invalidate queued and active work on lock/disconnect. Already transmitted
  /// PUTs can have landed; reconcile by reading instead of blindly retrying.
  void cancel() {
    _epoch++;
    for (final c in _inflight) {
      if (!c.isCompleted) c.complete();
    }
  }

  /// The store owns even an injected client.
  void close() {
    _closed = true;
    cancel();
    _client.close();
  }

  void _check(int epoch) {
    if (_closed || epoch != _epoch) _fail(S3Failure.cancelled);
  }

  Future<_Reply> _request(
    int epoch,
    bool put,
    String key,
    int limit, {
    Map<String, String> headers = const {},
    Uint8List? body,
    S3SnapshotSource? bodyFile,
    String? expectedBodyHash,
    S3SnapshotWriter? writeSnapshot,
    bool digest = false,
    Future<void> Function()? beforeSend,
  }) async {
    _check(epoch);
    if (bodyFile != null && (!put || body != null)) _fail(S3Failure.invalidObject);
    final abort = Completer<void>();
    _inflight.add(abort);
    // A timeout must also abort the socket, including while reading the response body.
    final timer = Timer(timeout, () {
      if (!abort.isCompleted) abort.complete();
    });
    bool sent = false;
    _S3FileRequest? fileRequest;
    S3Failure interrupted() => _closed || epoch != _epoch
        ? S3Failure.cancelled
        : put && sent
        ? S3Failure.writeUnconfirmed
        : S3Failure.unavailable;
    void check() {
      _check(epoch);
      if (abort.isCompleted) _fail(interrupted());
    }

    Future<_Reply> send() async {
      final credentials = await _credentials();
      check();
      final now = _now().toUtc();
      if (credentials.accessKeyId.isEmpty ||
          credentials.secretAccessKey.isEmpty ||
          [
            credentials.accessKeyId,
            credentials.secretAccessKey,
            if (credentials.sessionToken != null) credentials.sessionToken!,
          ].any((s) => s.isEmpty || s.contains(RegExp(r'[\x00-\x20\x7f]'))) ||
          (credentials.expiration != null &&
              !credentials.expiration!.isAfter(now))) {
        _fail(S3Failure.credentials);
      }
      final uri = target._object(key);
      final data = body ?? Uint8List(0);
      String? fileHash;
      int? fileBytes;
      if (bodyFile != null) {
        fileBytes = bodyFile.bytes;
        fileHash = bodyFile.sha256Hex;
        if (fileBytes <= 0 || fileBytes > maxSnapshotBytes) _fail(S3Failure.tooLarge);
        if (!_digest.hasMatch(fileHash) || (expectedBodyHash != null && fileHash != expectedBodyHash)) {
          _fail(S3Failure.invalidObject);
        }
      }
      final signed = await signS3Headers(
        credentials: credentials,
        region: target.region,
        now: now,
        method: put ? AWSHttpMethod.put : AWSHttpMethod.get,
        uri: uri,
        headers: headers,
        body: data,
        payloadHash: fileHash,
        contentLength: fileBytes,
      );
      check();
      final http.BaseRequest req = bodyFile != null
          ? (fileRequest = _S3FileRequest('PUT', uri, bodyFile, abort.future, check))
          : http.AbortableRequest(put ? 'PUT' : 'GET', uri, abortTrigger: abort.future);
      req.followRedirects = false;
      req.maxRedirects = 0;
      req.headers.addAll(signed);
      if (bodyFile != null) {
        req.contentLength = fileBytes;
      } else if (put) {
        (req as http.Request).bodyBytes = data;
      }
      if (beforeSend != null) {
        await beforeSend();
        check();
      }
      sent = true;
      final res = await _client.send(req);
      if (bodyFile != null && res.statusCode == 200 && fileRequest?.verified != true) _fail(S3Failure.invalidObject);
      check();
      final ceiling = res.statusCode == 200 ? limit : _errorBytes;
      if ((res.contentLength ?? 0) > ceiling) _fail(S3Failure.tooLarge);
      if (res.statusCode == 200 && (writeSnapshot != null || digest)) {
        var count = 0;
        Stream<List<int>> chunks() async* {
          await for (final chunk in res.stream) {
            check();
            if (chunk.length > ceiling - count) _fail(S3Failure.tooLarge);
            if (writeSnapshot != null) await writeSnapshot(count, chunk);
            count += chunk.length;
            yield chunk;
          }
          check();
        }
        final hash = (await sha256.bind(chunks()).first).toString();
        return _Reply(res.statusCode, res.headers['etag'], res.headers['x-amz-error-code'],
            Uint8List(0), digest: hash, bytes: count);
      }
      final buffer = BytesBuilder(copy: false);
      await for (final chunk in res.stream) {
        check();
        if (chunk.length > ceiling - buffer.length) _fail(S3Failure.tooLarge);
        buffer.add(chunk);
      }
      check();
      return _Reply(
        res.statusCode,
        res.headers['etag'],
        res.headers['x-amz-error-code'],
        buffer.takeBytes(),
      );
    }

    try {
      return await Future.any([
        send(),
        abort.future.then<_Reply>((_) => _fail(interrupted())),
      ]);
    } on S3SyncException {
      rethrow;
    } catch (_) {
      _fail(interrupted());
    } finally {
      timer.cancel();
      _inflight.remove(abort);
      if (!abort.isCompleted) abort.complete();
      await fileRequest?.close();
    }
  }

  bool _noSuchKey(_Reply r) {
    if (r.status != 404) return false;
    if (r.errorCode != null) return r.errorCode == 'NoSuchKey';
    // Require S3's explicit missing-key response. A missing bucket or generic
    // gateway 404 must never authorize first publication.
    final s = utf8.decode(r.body, allowMalformed: true);
    return RegExp(
      r'^\s*(?:<\?xml[^?]*\?>\s*)?<Error>\s*<Code>NoSuchKey</Code>',
    ).hasMatch(s);
  }

  Never _httpFailure(_Reply r, {bool writing = false}) {
    if (r.status == 401 || r.status == 403) _fail(S3Failure.forbidden);
    if (r.status == 409 || r.status == 412) _fail(S3Failure.conflict);
    _fail(
      writing && r.status >= 500
          ? S3Failure.writeUnconfirmed
          : S3Failure.unavailable,
    );
  }

  Future<S3HeadObservation> readHead() => _readHead(_epoch);
  Future<S3HeadObservation> _readHead(int epoch) async {
    final r = await _request(epoch, false, 'head.json', maxHeadBytes);
    if (_noSuchKey(r)) return S3HeadObservation._(_identity, null, null);
    if (r.status != 200) _httpFailure(r);
    final token = r.etag;
    if (token == null || !_etag.hasMatch(token)) _fail(S3Failure.invalidObject);
    _reference(
      r.body,
    ); // Validate lookup bounds; never replace Rust MAC/schema/identity checks.
    return S3HeadObservation._(_identity, r.body.asUnmodifiableView(), token);
  }

  Future<Uint8List> readSnapshot(S3HeadObservation observation, {S3SnapshotWriter? writeSnapshot}) async {
    if (observation._store != _identity || observation.isMissing)
      _fail(S3Failure.invalidObject);
    final epoch = _epoch;
    final body = await _verifiedSnapshot(epoch, _reference(observation.bytes!), writeSnapshot: writeSnapshot);
    final latest = await _readHead(epoch);
    if (latest.isMissing ||
        latest.etag != observation.etag ||
        !_same(latest.bytes!, observation.bytes!))
      _fail(S3Failure.conflict);
    return body;
  }

  Future<Uint8List> _verifiedSnapshot(int epoch, _HeadRef ref, {S3SnapshotWriter? writeSnapshot, bool digestOnly = false}) async {
    final r = await _request(epoch, false, ref.snapshot, maxSnapshotBytes,
        writeSnapshot: writeSnapshot, digest: digestOnly);
    if (_noSuchKey(r)) _fail(S3Failure.missingSnapshot);
    if (r.status != 200) _httpFailure(r);
    final size = r.digest == null ? r.body.length : r.bytes;
    if (size == 0 || (r.digest ?? sha256.convert(r.body).toString()) != ref.hash)
      _fail(S3Failure.invalidObject);
    return r.body;
  }

  static String _archivePrefix(Uint8List bytes) {
    _reference(bytes);
    final h = jsonDecode(utf8.decode(bytes)) as Map;
    return 'history/protected/v1/${h['mac']}';
  }

  /// Protect both original objects, never overwriting existing history. 412 is only a
  /// candidate for idempotence: no local authority comes from these PUTs.
  Future<void> protectPrevious(
    S3HeadObservation old,
    Future<void> Function() guard, {
    Future<S3SnapshotSource> Function()? snapshotSource,
    S3SnapshotWriter? writeSnapshot,
  }) async {
    if ((snapshotSource == null) != (writeSnapshot == null)) _fail(S3Failure.invalidObject);
    if (old._store != _identity || old.isMissing)
      _fail(S3Failure.invalidObject);
    final prefix = _archivePrefix(old.bytes!), epoch = _epoch;
    final ref = _reference(old.bytes!);
    final bytes = await readSnapshot(old, writeSnapshot: writeSnapshot);
    final snapshotFile = await snapshotSource?.call();
    for (final part in [
      (key: '$prefix/snapshot.ovb', bytes: bytes, file: snapshotFile, hash: ref.hash),
      (key: '$prefix/head.json', bytes: old.bytes!, file: null, hash: sha256.convert(old.bytes!).toString()),
    ]) {
      Future<bool> existing() async {
        final found = await _request(
          epoch,
          false,
          part.key,
          part.key.endsWith('.ovb') ? maxSnapshotBytes : maxHeadBytes,
          digest: part.key.endsWith('.ovb'),
        );
        if (_noSuchKey(found)) return false;
        if (found.status != 200) _httpFailure(found);
        if (part.key.endsWith('.ovb') ? (found.bytes == 0 || found.digest != part.hash)
            : !_same(found.body, part.bytes)) _fail(S3Failure.invalidObject);
        return true;
      }

      // Retrying after an interruption starts with a read, never a blind second PUT.
      if (await existing()) continue;
      try {
        final r = await _request(
          epoch,
          true,
          part.key,
          _errorBytes,
          headers: const {'if-none-match': '*'},
          body: part.file == null ? part.bytes : null,
          bodyFile: part.file,
          expectedBodyHash: part.hash,
          beforeSend: guard,
        );
        if (r.status == 412) {
          if (!await existing()) _fail(S3Failure.conflict);
        } else if (r.status != 200) {
          _httpFailure(r, writing: true);
        } else if (!await existing()) {
          _fail(S3Failure.writeUnconfirmed);
        }
      } on S3SyncException catch (e) {
        if (e.code == S3Failure.writeUnconfirmed) {
          // Do not advance to the next object in this attempt, even if the one uncertain
          // write landed. A later explicit retry reuses only byte-identical objects.
          await existing();
        }
        rethrow;
      }
    }
  }

  /// Do not accept a free-form key: grant GET only on the current control object and the
  /// two protected objects, or the exact candidate snapshot during pending recovery.
  Future<Map<String, String>> proofQueries(
    Uint8List head, {
    required bool archived,
  }) async {
    final ref = _reference(head), prefix = _archivePrefix(head), epoch = _epoch;
    final cred = await _credentials(), now = _now().toUtc();
    _check(epoch);
    if (cred.expiration != null && !cred.expiration!.isAfter(now))
      _fail(S3Failure.credentials);
    Future<String> make(String key) =>
        signS3ReadQuery(cred, target.region, now, target._object(key));
    final result = {
      'live': await make('head.json'),
      'snapshot': await make(archived ? '$prefix/snapshot.ovb' : ref.snapshot),
      if (archived) 'archived': await make('$prefix/head.json'),
    };
    _check(epoch);
    return result;
  }

  /// Write only a Rust-prepared, already-authorized plan. Never overwrite an
  /// existing snapshot, publish an unconditional head, or advance local state.
  Future<S3HeadObservation> publishPrepared({
    required S3HeadObservation expected,
    required Uint8List preparedHead,
    Uint8List? encryptedSnapshot,
    S3SnapshotSource? snapshotFile,
    required S3PublishGuard authorize,
  }) async {
    final epoch = _epoch;
    _check(epoch);
    if (expected._store != _identity || (encryptedSnapshot == null) == (snapshotFile == null))
      _fail(S3Failure.invalidObject);
    if ((encryptedSnapshot != null && (encryptedSnapshot.isEmpty || encryptedSnapshot.length > maxSnapshotBytes)) ||
        preparedHead.length > maxHeadBytes)
      _fail(S3Failure.tooLarge);
    // Keep mutable byte callers isolated. Private files are signed with their full
    // SHA-256 and checked against the prepared head without a second large buffer.
    final head = Uint8List.fromList(preparedHead).asUnmodifiableView();
    final bytes = encryptedSnapshot == null ? null : Uint8List.fromList(encryptedSnapshot).asUnmodifiableView();
    final ref = _reference(head);
    if (bytes != null && sha256.convert(bytes).toString() != ref.hash)
      _fail(S3Failure.invalidObject);
    final snap = await _request(
      epoch,
      true,
      ref.snapshot,
      _errorBytes,
      headers: const {'if-none-match': '*'},
      body: bytes,
      bodyFile: snapshotFile,
      expectedBodyHash: ref.hash,
      beforeSend: () => authorize(expected, head),
    );
    if (snap.status != 200 && snap.status != 412) {
      _httpFailure(snap, writing: true);
    }
    // Even a successful PUT must be read back before publishing the control object.
    await _verifiedSnapshot(epoch, ref, digestOnly: true);
    final result = await _request(
      epoch,
      true,
      'head.json',
      _errorBytes,
      headers: expected.isMissing
          ? const {'if-none-match': '*'}
          : {'if-match': expected.etag!},
      body: head,
      beforeSend: () => authorize(expected, head),
    );
    if (result.status != 200) _httpFailure(result, writing: true);
    final confirmed = await _confirm(epoch, head);
    await authorize(expected, head);
    _check(epoch);
    return confirmed;
  }

  /// Read-only recovery after a timeout/lost response. Confirms bytes and
  /// snapshot SHA-256, not vault authenticity; the Agent alone owns any ACK.
  Future<S3HeadObservation> confirmPrepared(Uint8List preparedHead) {
    if (preparedHead.length > maxHeadBytes) _fail(S3Failure.tooLarge);
    return _confirm(_epoch, Uint8List.fromList(preparedHead));
  }

  Future<S3HeadObservation> _confirm(int epoch, Uint8List head) async {
    final ref = _reference(head);
    final actual = await _readHead(epoch);
    if (actual.isMissing || !_same(actual.bytes!, head))
      _fail(S3Failure.conflict);
    await _verifiedSnapshot(epoch, ref, digestOnly: true);
    final latest = await _readHead(epoch);
    if (latest.isMissing ||
        latest.etag != actual.etag ||
        !_same(latest.bytes!, head)) {
      _fail(S3Failure.conflict);
    }
    _check(epoch);
    return latest;
  }

  static bool _same(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }
}
