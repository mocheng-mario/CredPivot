import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

/// 坚果云协作锁。调用方先落盘阶段，再发一次无重试的 GET / PUT / MOVE。
class LockScope {
  const LockScope(this.location, this.username, this.root);
  final String location;
  final String username;
  final String root;
  String get key => '$location\n$username\n$root';
  bool get valid => RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(location) &&
      username.isNotEmpty && root.isNotEmpty;
}

class LockExchange {
  const LockExchange(this.method, this.path, {this.destination, this.body});
  final String method;
  final String path;
  final String? destination;
  final List<int>? body;
}

class LockHttpResult {
  const LockHttpResult(this.status, this.body) : unknown = false;
  const LockHttpResult.unknown() : status = null, body = const [], unknown = true;
  final int? status;
  final List<int> body;
  final bool unknown;
  bool get missing => status == 404;
}

class LockOutcome {
  const LockOutcome(this.kind, {this.holder = '', this.createdAt = ''});
  final String kind;
  final String holder;
  final String createdAt;
}

String lockCanonical(Object? value) {
  if (value is Map) {
    final keys = value.keys.map((key) => key.toString()).toList()..sort();
    return '{${keys.map((key) => '${jsonEncode(key)}:${lockCanonical(value[key])}').join(',')}}';
  }
  if (value is List) return '[${value.map(lockCanonical).join(',')}]';
  return jsonEncode(value);
}

class RemoteLock {
  RemoteLock(this.file, this.exchange, this.scope);
  final File file;
  final Future<LockHttpResult> Function(LockExchange request) exchange;
  final LockScope scope;

  static const _held = 'HELD';
  static const _releasePending = 'RELEASE_PENDING';
  static const _acquirePending = 'ACQUIRE_PENDING';
  static const _candidateReady = 'CANDIDATE_READY';
  static const _candidatePending = 'CANDIDATE_PUT_PENDING';
  static const _prepared = 'PREPARED';
  static const _headPending = 'HEAD_WRITE_PENDING';

  Future<bool> headWritePending() async => (await _load())['publish_phase'] == _headPending;
  Future<bool> releasePending() async => (await _load())['lock_phase'] == _releasePending;
  Future<String?> currentLockId() async {
    final state = await _load();
    final id = state['lock_id'];
    return state['lock_phase'] == _held && id is String ? id : null;
  }

  Future<({Object? base, Object? intended})> pendingHeads() async {
    final state = await _load();
    return (base: state['base_head'], intended: state['intended_head']);
  }

  /// 只看当前同步位置。根上的 publish_enabled 不生效，换一个坚果云目录不会继承。
  Future<bool> publishEnabled() async => (await _load())['publish_enabled'] == true;

  Future<void> setPublishEnabled(bool enabled) async {
    if (!scope.valid) throw StateError('sync.lock.unknown');
    final state = await _load();
    if (enabled) state['publish_enabled'] = true;
    else state.remove('publish_enabled');
    await _write(state);
  }

  /// 停写后收尾已有的获取操作。新的候选只在发布启用时创建。
  Future<bool> releaseAfterDisable() async {
    final state = await _load();
    if (state['publish_phase'] == _headPending) return false;
    switch (state['lock_phase']) {
      case _held:
      case _releasePending:
        return release();
      case _acquirePending:
        final outcome = await _continue(state);
        return outcome.kind == 'acquired' && await release();
      case _prepared:
      case _candidatePending:
      case _candidateReady:
        _retire(state);
        await _write(state);
        return true;
      case 'IDLE':
        return true;
      default:
        return false;
    }
  }

  Future<void> markHeadWritePending({required Object? base, required Object intended}) async {
    final state = await _load();
    if (state['lock_phase'] != _held || state['lock_id'] is! String) {
      throw StateError('sync.lock.unknown');
    }
    state['publish_phase'] = _headPending;
    state['base_head'] = base;
    state['intended_head'] = intended;
    await _write(state);
  }

  Future<void> clearHeadWritePending() async {
    final state = await _load();
    state['publish_phase'] = '';
    state.remove('base_head');
    state.remove('intended_head');
    await _write(state);
  }

  Future<LockOutcome> acquire({required String deviceName, required String platform}) async {
    if (!scope.valid) return const LockOutcome('unknown');
    var state = await _load();
    if (state['lock_phase'] == _releasePending) return const LockOutcome('releasePending');
    if (state['publish_phase'] == _headPending) return const LockOutcome('unknown');
    if (state['lock_phase'] == _candidatePending) {
      _retire(state);
      await _write(state);
    }
    if (state['lock_phase'] == _acquirePending || state['lock_phase'] == _candidateReady ||
        state['lock_phase'] == _prepared || state['lock_phase'] == _held) {
      return _continue(state);
    }
    final directory = await exchange(const LockExchange('MKCOL', 'locks/'));
    if (directory.unknown || ![201, 204, 405].contains(directory.status)) {
      return const LockOutcome('unknown');
    }
    final occupied = await exchange(const LockExchange('GET', 'locks/publish.lock'));
    if (occupied.unknown) return const LockOutcome('unknown');
    if (occupied.status == 200) return _busy(occupied.body);
    if (!occupied.missing) return const LockOutcome('unknown');
    final id = _uuid();
    final body = _body(id, deviceName, platform);
    state = await _load();
    state['lock_phase'] = _prepared;
    state['lock_id'] = id;
    state['lock_body_base64'] = base64Encode(body);
    await _write(state);
    return _continue(state);
  }

  Future<bool> release() async {
    var state = await _load();
    if (state['publish_phase'] == _headPending) return false;
    final id = state['lock_id'];
    if (id is! String || state['lock_phase'] == '' || state['lock_phase'] == 'IDLE') return true;
    if (state['lock_phase'] != _held && state['lock_phase'] != _releasePending) return false;
    state['lock_phase'] = _releasePending;
    await _write(state);
    final stored = base64Decode(state['lock_body_base64'] as String);
    final recordPath = 'locks/released-$id.json';
    final record = await exchange(LockExchange('GET', recordPath));
    final fixed = await exchange(const LockExchange('GET', 'locks/publish.lock'));
    if (record.unknown || fixed.unknown) return false;
    if (_same(record, stored)) {
      if (fixed.status == 200 && _same(fixed, stored)) return false;
      return _finishRelease(state);
    }
    if (!record.missing) return false;
    if (!(fixed.status == 200 && _same(fixed, stored))) return false;
    final moved = await exchange(LockExchange('MOVE', 'locks/publish.lock', destination: recordPath));
    if (moved.unknown || ![201, 204, 409, 412].contains(moved.status)) {
      final again = await exchange(LockExchange('GET', recordPath));
      if (!_same(again, stored)) return false;
    }
    final visible = await exchange(LockExchange('GET', recordPath));
    final current = await exchange(const LockExchange('GET', 'locks/publish.lock'));
    if (!_same(visible, stored) || current.unknown) return false;
    if (current.status == 200 && _same(current, stored)) return false;
    return _finishRelease(state);
  }

  Future<LockOutcome> _continue(Map<String, dynamic> state) async {
    final id = state['lock_id'];
    final encoded = state['lock_body_base64'];
    if (id is! String || encoded is! String) return const LockOutcome('unknown');
    final stored = base64Decode(encoded);
    if (state['lock_phase'] == _prepared) {
      final candidate = await exchange(LockExchange('GET', 'locks/candidate-$id.json'));
      if (candidate.unknown) return const LockOutcome('unknown');
      if (!candidate.missing) {
        _retire(state);
        await _write(state);
        return const LockOutcome('retryable');
      }
      state['lock_phase'] = _candidatePending;
      await _write(state);
      final put = await exchange(LockExchange('PUT', 'locks/candidate-$id.json', body: stored));
      if (put.unknown || ![200, 201, 204].contains(put.status)) {
        // 还没发 MOVE。这个 lock_id 作废，孤儿候选留在远端，下次换新 ID。
        _retire(state);
        await _write(state);
        return const LockOutcome('retryable');
      }
      final visible = await exchange(LockExchange('GET', 'locks/candidate-$id.json'));
      if (!_same(visible, stored)) {
        _retire(state);
        await _write(state);
        return const LockOutcome('retryable');
      }
      state['lock_phase'] = _candidateReady;
      await _write(state);
    }
    if (state['lock_phase'] == _candidateReady || state['lock_phase'] == _acquirePending) {
      if (state['lock_phase'] != _acquirePending) {
        state['lock_phase'] = _acquirePending;
        await _write(state);
      }
      // 超时后只重放这一次 MOVE，不另建候选。
      await exchange(LockExchange('MOVE', 'locks/candidate-$id.json', destination: 'locks/publish.lock'));
    }
    final fixed = await exchange(const LockExchange('GET', 'locks/publish.lock'));
    final released = await exchange(LockExchange('GET', 'locks/released-$id.json'));
    final candidate = await exchange(LockExchange('GET', 'locks/candidate-$id.json'));
    if (fixed.unknown || released.unknown || candidate.unknown) return const LockOutcome('unknown');
    if (!released.missing) return const LockOutcome('unknown');
    if (fixed.status == 200 && _same(fixed, stored) && candidate.missing) {
      state['lock_phase'] = _held;
      await _write(state);
      return const LockOutcome('acquired');
    }
    if (state['lock_phase'] == _held || state['lock_phase'] == _acquirePending) return const LockOutcome('unknown');
    if (fixed.status == 200) return _busy(fixed.body);
    return const LockOutcome('retryable');
  }

  Future<bool> _finishRelease(Map<String, dynamic> state) async {
    state['lock_phase'] = 'IDLE';
    state.remove('lock_id');
    state.remove('lock_body_base64');
    state['publish_phase'] = '';
    await _write(state);
    return true;
  }

  LockOutcome _busy(List<int> body) {
    try {
      final object = jsonDecode(utf8.decode(body));
      if (object is Map && object['resource'] == 'vault-publish') {
        return LockOutcome('busy',
            holder: object['device_name']?.toString() ?? '',
            createdAt: object['created_at']?.toString() ?? '');
      }
    } catch (_) {}
    return const LockOutcome('busy');
  }

  void _retire(Map<String, dynamic> state) {
    final id = state['lock_id'];
    final retired = (state['retired_ids'] as List?)?.map((item) => item.toString()).toList() ?? <String>[];
    if (id is String && id.isNotEmpty) retired.add(id);
    state['retired_ids'] = retired.length <= 32 ? retired : retired.sublist(retired.length - 32);
    state['lock_phase'] = 'IDLE';
    state.remove('lock_id');
    state.remove('lock_body_base64');
  }

  bool _same(LockHttpResult result, List<int> stored) =>
      result.status == 200 && _bytesEqual(result.body, stored);

  bool _bytesEqual(List<int> left, List<int> right) {
    if (left.length != right.length) return false;
    for (var i = 0; i < left.length; i++) {
      if (left[i] != right[i]) return false;
    }
    return true;
  }

  List<int> _body(String id, String deviceName, String platform) => utf8.encode(jsonEncode({
        'version': 1,
        'resource': 'vault-publish',
        'lock_id': id,
        'device_id': _deviceId,
        'device_name': _label(deviceName),
        'platform': platform == 'android' ? 'android' : 'macos',
        'created_at': DateTime.now().toUtc().toIso8601String(),
      }));

  String _label(String raw) {
    final cleaned = raw.replaceAll(RegExp(r'[\u0000-\u001F]'), ' ').trim();
    if (cleaned.isEmpty) return 'device';
    return cleaned.length <= 80 ? cleaned : cleaned.substring(0, 80);
  }

  String _deviceId = '';

  Future<Map<String, dynamic>> _load() async {
    Map<String, dynamic> root = {'version': 1, 'device_id': _uuid(), 'scopes': <String, dynamic>{}};
    if (await file.exists()) {
      if (await file.length() > 256 * 1024) throw StateError('sync.lock.unknown');
      final decoded = jsonDecode(await file.readAsString());
      if (decoded is! Map || decoded['version'] != 1 || decoded['device_id'] is! String || decoded['scopes'] is! Map) {
        throw StateError('sync.lock.unknown');
      }
      root = Map<String, dynamic>.from(decoded);
    }
    _deviceId = root['device_id'] as String;
    final scopes = Map<String, dynamic>.from(root['scopes'] as Map);
    final current = scopes[scope.key];
    if (scopes.containsKey(scope.key) && current is! Map) throw StateError('sync.lock.unknown');
    final state = current is Map ? Map<String, dynamic>.from(current) : <String, dynamic>{
      'lock_phase': 'IDLE',
      'publish_phase': '',
      'retired_ids': <String>[],
    };
    final phase = state['lock_phase'];
    final publishPhase = state['publish_phase'];
    if (!['IDLE', _prepared, _candidatePending, _candidateReady, _acquirePending, _held, _releasePending].contains(phase) ||
        !['', _headPending].contains(publishPhase) ||
        (phase != 'IDLE' && (state['lock_id'] is! String || state['lock_body_base64'] is! String)) ||
        (publishPhase == _headPending && (phase != _held || state['intended_head'] is! Map)) ||
        (state.containsKey('publish_enabled') && state['publish_enabled'] is! bool)) {
      throw StateError('sync.lock.unknown');
    }
    state['_root'] = root;
    state['_scopes'] = scopes;
    return state;
  }

  Future<void> _write(Map<String, dynamic> state) async {
    final stored = Map<String, dynamic>.from(state)..remove('_root')..remove('_scopes')..remove('protocol_hold');
    final root = Map<String, dynamic>.from(state['_root'] as Map);
    final scopes = Map<String, dynamic>.from(state['_scopes'] as Map);
    scopes[scope.key] = stored;
    state['_scopes'] = scopes;
    root['scopes'] = scopes;
    root['device_id'] = _deviceId;
    root.remove('publish_enabled');
    state['_root'] = root;
    await file.parent.create(recursive: true);
    final temporary = File('${file.path}.tmp');
    await temporary.writeAsString(jsonEncode(root), flush: true);
    await temporary.rename(file.path);
  }

  String _uuid() {
    final bytes = Uint8List.fromList(List<int>.generate(16, (_) => Random.secure().nextInt(256)));
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    final hex = bytes.map((value) => value.toRadixString(16).padLeft(2, '0')).join();
    return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}';
  }
}
