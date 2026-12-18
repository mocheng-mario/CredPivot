import 'dart:convert';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import 'agent_bridge.dart';

typedef SyncCiphertextAgent = Future<Map<String, dynamic>> Function(Map<String, dynamic> request);

final class _CipherDigestSink implements Sink<Digest> {
  String? value;
  @override
  void add(Digest digest) { value = digest.toString(); }
  @override
  void close() {}
}

/// Only Rust-issued, session-bound tickets cross the Agent JSON boundary.
class SyncCiphertext {
  SyncCiphertext._(this.ticket, this.path, this._call, {this.bytes, this.sha256Hex});
  final SyncCiphertextAgent _call;
  final Map<String, dynamic> ticket;
  final String path;
  final int? bytes;
  final String? sha256Hex;
  static const maxBytes = 64 * 1024 * 1024;

  static Future<Map<String, dynamic>> _agent(Map<String, dynamic> request) async =>
      AgentBridge.payloadOf(await AgentBridge.request(request));

  static Future<SyncCiphertext> create({bool empty = false, SyncCiphertextAgent? agent}) async {
    final call = agent ?? _agent;
    final result = await call({'type': 'sync_ciphertext_begin', 'empty': empty});
    return _parse(result, call);
  }

  static SyncCiphertext _parse(Map<String, dynamic> result, [SyncCiphertextAgent? agent]) {
    final ticket = result['file'], path = result['path'];
    if (ticket is! Map || ticket['id'] is! String || ticket['generation'] is! int ||
        path is! String || !path.startsWith('/')) {
      throw AgentException('vault', 'sync.cloud.staging');
    }
    return SyncCiphertext._(Map<String, dynamic>.unmodifiable(ticket), path, agent ?? _agent,
        bytes: result['bytes'] as int?, sha256Hex: result['sha256'] as String?);
  }

  static Future<SyncCiphertext> inspect(Object? ticket, {SyncCiphertextAgent? agent}) async {
    if (ticket is! Map) throw AgentException('vault', 'sync.cloud.staging');
    final call = agent ?? _agent;
    return _parse(await call({'type': 'sync_ciphertext_inspect', 'file': ticket}), call);
  }

  static Future<void> release(Object? ticket, {SyncCiphertextAgent? agent}) async {
    if (ticket is! Map) return;
    try { await (agent ?? _agent)({'type': 'sync_ciphertext_end', 'file': ticket}); } catch (_) {
      // Lock/cancel may already have released it; owned orphan receipts are swept on the next run.
    }
  }

  Future<void> dispose() => release(ticket, agent: _call);
  /// Read through Rust's no-follow, inode-bound descriptor checks, never a reopened Dart path.
  Stream<List<int>> openRead() async* {
    if (bytes == null || sha256Hex == null) {
      yield* (await inspect(ticket, agent: _call)).openRead();
      return;
    }
    final size = bytes!, expected = sha256Hex!;
    if (size < 4 || size > maxBytes || !RegExp(r'^[a-f0-9]{64}$').hasMatch(expected)) {
      throw AgentException('vault', 'sync.errors.integrity');
    }
    final digest = _CipherDigestSink(), hash = sha256.startChunkedConversion(digest);
    var closed = false;
    try {
      for (var offset = 0; offset < size;) {
        final length = size - offset < 64 * 1024 ? size - offset : 64 * 1024;
        final reply = await _call({'type': 'sync_ciphertext_read', 'file': ticket,
          'offset': offset, 'length': length, 'expected_bytes': size});
        final encoded = reply['bytes'];
        if (encoded is! String || encoded.length > ((length + 2) ~/ 3) * 4) {
          throw AgentException('vault', 'sync.errors.integrity');
        }
        final Uint8List chunk;
        try { chunk = base64Decode(encoded); }
        on FormatException { throw AgentException('vault', 'sync.errors.integrity'); }
        if (chunk.length != length) throw AgentException('vault', 'sync.errors.integrity');
        hash.add(chunk);
        offset += length;
        yield chunk;
      }
      hash.close(); closed = true;
      if (digest.value != expected) throw AgentException('vault', 'sync.errors.integrity');
    } finally { if (!closed) hash.close(); }
  }

  /// The ticket, not a Dart path, authorizes each bounded write to the original private file.
  Future<void> writeChunk(int offset, List<int> chunk) async {
    if (offset < 0 || offset > maxBytes || chunk.length > maxBytes - offset) {
      throw AgentException('vault', 'sync.errors.responseTooLarge');
    }
    for (var start = 0; start < chunk.length; start += 64 * 1024) {
      final end = start + 64 * 1024 < chunk.length ? start + 64 * 1024 : chunk.length;
      final reply = await _call({'type': 'sync_ciphertext_write', 'file': ticket,
        'offset': offset + start, 'bytes': base64Encode(chunk.sublist(start, end))});
      if (reply['written'] != true) throw AgentException('vault', 'sync.cloud.staging');
    }
  }

  /// Backpressure is awaited per chunk; neither the file sink nor SHA retains the whole snapshot.
  static Future<({int bytes, String sha256})> consume(Stream<List<int>> input,
      {SyncCiphertext? outputFile, int limit = maxBytes, bool ciphertext = true}) async {
    var length = 0;
    const magic = [79, 86, 66, 49];
    Stream<List<int>> checked() async* {
      await for (final chunk in input) {
        if (chunk.length > limit - length) throw AgentException('vault', 'sync.errors.responseTooLarge');
        if (ciphertext) {
          for (var i = 0; i < chunk.length && length + i < magic.length; i++) {
            if (chunk[i] != magic[length + i]) throw AgentException('vault', 'sync.errors.integrity');
          }
        }
        if (outputFile != null) await outputFile.writeChunk(length, chunk);
        length += chunk.length;
        yield chunk;
      }
      if (ciphertext && length < magic.length) throw AgentException('vault', 'sync.errors.integrity');
    }
    final digest = await sha256.bind(checked()).single;
    return (bytes: length, sha256: digest.toString());
  }
}
