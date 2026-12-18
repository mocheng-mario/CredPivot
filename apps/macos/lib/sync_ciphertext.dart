import 'dart:convert';
import 'dart:io';
import 'package:crypto/crypto.dart';
import 'agent_bridge.dart';

typedef SyncCiphertextAgent = Future<Map<String, dynamic>> Function(Map<String, dynamic> request);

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
  Stream<List<int>> openRead() => File(path).openRead(0, bytes);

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
