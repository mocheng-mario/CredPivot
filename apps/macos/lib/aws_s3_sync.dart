import 'dart:convert';

import 'package:credpivot_aws_s3/credpivot_aws_s3.dart';
import 'package:flutter/services.dart';

import 'agent_bridge.dart';
import 'app_ui.dart' show tr;
import 'sync_ciphertext.dart';
import 'remote_lock.dart' show lockCanonical;

const awsS3Provider = 'aws_s3';
S3SnapshotSource _snapshotSource(SyncCiphertext file) {
  final bytes = file.bytes, hash = file.sha256Hex;
  if (bytes == null || hash == null) throw const S3SyncException(S3Failure.invalidObject);
  return S3SnapshotSource(bytes: bytes, sha256Hex: hash, openRead: file.openRead);
}
typedef S3Agent = Future<Map<String, dynamic>> Function(
    Map<String, dynamic> request);
typedef S3Device = Future<String?> Function(
    String method, Map<String, dynamic> args);
typedef S3StoreFactory = AwsS3VaultStore Function(
    AwsS3Target target, Future<AWSCredentials> Function() credentials);

/// Only the native device store serializes this draft. Never put it in AppSettings or logs.
final class S3DraftCredentials {
  S3DraftCredentials(this.id, this.secret, [this.token = '']);
  final String id, secret, token;
  bool get valid =>
      id.isNotEmpty &&
      secret.isNotEmpty &&
      id.length <= 256 &&
      secret.length <= 2048 &&
      token.length <= 16384 &&
      [id, secret, token].every((s) => !s.contains(RegExp(r'[\x00-\x20\x7f]')));
  @override
  String toString() => 'S3DraftCredentials([redacted])';
  String get _record => jsonEncode(
      {'id': id, 'secret': secret, if (token.isNotEmpty) 'token': token});
  AWSCredentials get _value {
    if (!valid) throw const S3SyncException(S3Failure.credentials);
    return AWSCredentials(id, secret, token.isEmpty ? null : token);
  }

  static S3DraftCredentials? _fromRecord(String? record) {
    if (record == null) return null;
    try {
      final m = jsonDecode(record);
      if (m is Map &&
          m['id'] is String &&
          m['secret'] is String &&
          (m['token'] == null || m['token'] is String)) {
        final d = S3DraftCredentials(m['id'] as String, m['secret'] as String,
            (m['token'] as String?) ?? '');
        if (d.valid) return d;
      }
    } catch (_) {}
    throw const S3SyncException(S3Failure.credentials);
  }
}

final class AwsS3Sync {
  AwsS3Sync(
      {required this.agent, required this.device, S3StoreFactory? factory})
      : _factory = factory ??
            ((target, credentials) =>
                AwsS3VaultStore(target: target, credentials: credentials));
  static const _channel = MethodChannel('credpivot/agent');
  static final instance = AwsS3Sync(
    agent: (request) async =>
        AgentBridge.payloadOf(await AgentBridge.request(request)),
    device: (method, args) => _channel.invokeMethod<String>(method, args),
  );
  final S3Agent agent;
  final S3Device device;
  final S3StoreFactory _factory;
  final Set<AwsS3VaultStore> _active = {};
  int _generation = 0;
  void cancel() {
    _generation++;
    for (final s in _active.toList()) {
      s.cancel();
    }
  }

  void _check(int g) {
    if (g != _generation) throw const S3SyncException(S3Failure.cancelled);
  }

  static PlatformException _error(String key) =>
      PlatformException(code: key, message: tr(key));
  static AwsS3Target _target(Map m) {
    if ((m['channel'] != 'aws' && m['channel'] != 'r2') ||
        (m['account_id'] != null && m['account_id'] is! String) ||
        m['region'] is! String ||
        m['bucket'] is! String ||
        m['prefix'] is! String) {
      throw const S3SyncException(S3Failure.configuration);
    }
    final t = AwsS3Target(
        channel: m['channel'] as String,
        accountId: m['account_id'] as String?,
        region: m['region'] as String,
        bucket: m['bucket'] as String,
        prefix: m['prefix'] as String);
    if (m['location'] != null && m['location'] != t.location) {
      throw const S3SyncException(S3Failure.configuration);
    }
    return t;
  }

  static Map<String, dynamic> _metadata(AwsS3Target t) => {
        'channel': t.channel,
        if (t.accountId != null) 'account_id': t.accountId,
        'region': t.region,
        'bucket': t.bucket,
        'prefix': t.prefix,
        'location': t.location
      };
  static Map<String, dynamic> present(Map config) {
    final t = _target(config);
    return {
      ..._metadata(t),
      'provider': awsS3Provider,
      'root': '${t.channel == 'r2' ? 'R2' : 'AWS'} · ${t.bucket}/${t.prefix}',
      'automatic': false,
      'writes_paused': false,
      'interval_seconds': 300
    };
  }

  Future<Map> _settings(int g) async {
    _check(g);
    final r = await agent({'type': 'app_settings_get'});
    _check(g);
    if (r['settings'] is! Map || (r['warning']?.toString() ?? '').isNotEmpty) {
      throw _error('sync.errors.settingsRead');
    }
    return r['settings'] as Map;
  }

  Future<void> _bound(int g, AwsS3Target t) async {
    final s = await _settings(g), binding = s[awsS3Provider];
    if (binding is! Map || _target(binding).location != t.location) {
      throw const S3SyncException(S3Failure.cancelled);
    }
  }

  Future<String?> _secure(int g, String op, AwsS3Target t,
      [String? record, Map<String, dynamic>? expected]) async {
    _check(g);
    final r = await device(op, {
      'location': t.location,
      ...?expected,
      if (record != null) 'record': record
    });
    _check(g);
    return r;
  }

  Future<AWSCredentials> _stored(int g, AwsS3Target t) async {
    final d = S3DraftCredentials._fromRecord(
        await _secure(g, 's3ReadCredentials', t));
    if (d == null) throw const S3SyncException(S3Failure.credentials);
    return d._value;
  }

  Future<T> _use<T>(
      int g, AwsS3Target t, Future<T> Function(AwsS3VaultStore) action,
      {S3DraftCredentials? draft}) async {
    _check(g);
    final s = _factory(t, () async {
      _check(g);
      return draft?._value ?? await _stored(g, t);
    });
    _active.add(s);
    try {
      final r = await action(s);
      try { _check(g); } catch (_) {
        if (r is Map) await SyncCiphertext.release(r['remote_file'], agent: agent);
        rethrow;
      }
      return r;
    } finally {
      _active.remove(s);
      s.close();
    }
  }

  Future<void> _configure(int g, Map<String, dynamic>? settings,
      {Map? head, int? generation, String? disconnectLocation, Map<String,dynamic>? disconnectSession}) async {
    _check(g);
    final r = await agent({
      'type': 'sync_aws_s3_configure',
      'settings': settings,
      if (disconnectLocation != null) 'disconnect_location': disconnectLocation,
      if (disconnectSession != null) 'disconnect_session': disconnectSession,
      if (head != null) 'bootstrap_head': head,
      if (generation != null) 'bootstrap_generation': generation
    });
    // A confirmed detach remains effective across a subsequent lock; skip secret cleanup in the new session.
    if (disconnectLocation == null) _check(g);
    if (r['saved'] != true) throw _error('sync.errors.settingsWrite');
  }

  Future<int> _newDevice(int g) async {
    _check(g);
    final s = await agent({'type': 'status'});
    _check(g);
    if (s['vault_exists'] != false ||
        s['unlocked'] != false ||
        s['vault_lock_generation'] is! int) {
      throw _error('sync.bootstrap.existing');
    }
    return s['vault_lock_generation'] as int;
  }

  Future<Map<String, dynamic>> _readPair(
      AwsS3VaultStore s, AwsS3Target t, {bool bootstrap = false}) async {
    final h = await s.readHead();
    if (h.isMissing) return {'empty': true, 'location': t.location};
    final file = await SyncCiphertext.create(empty: bootstrap, agent: agent);
    try {
      // Preserve SHA verification and the original conditional Head re-read.
      await s.readSnapshot(h, writeSnapshot: file.writeChunk);
      final checked = await SyncCiphertext.inspect(file.ticket, agent: agent);
      return {
        'location': t.location,
        'head': jsonDecode(utf8.decode(h.bytes!)),
        'etag': h.etag,
        'remote_file': file.ticket,
        'remote_bytes': checked.bytes,
      };
    } catch (_) { await file.dispose(); rethrow; }
  }

  Future<Map<String, dynamic>> _bootstrapRead(int g, Map args) async {
    final t = _target(args), d = args['s3_credentials'];
    // An unbound device may use only the credentials typed for this dialog.
    if (d is! S3DraftCredentials || !d.valid)
      throw const S3SyncException(S3Failure.credentials);
    final before = await _newDevice(g);
    final pair = await _use(g, t, (s) => _readPair(s, t, bootstrap: true), draft: d);
    try {
      if (before != await _newDevice(g)) throw const S3SyncException(S3Failure.cancelled);
      return pair;
    } catch (_) { await SyncCiphertext.release(pair['remote_file'], agent: agent); rethrow; }
  }

  Future<Map<String, dynamic>> _save(int g, Map args,
      {bool restoring = false}) async {
    final t = _target(args), s = await _settings(g), current = s[awsS3Provider];
    if (s['webdav'] != null ||
        s['google_drive'] != null ||
        (current != null &&
            (current is! Map || _target(current).location != t.location))) {
      throw _error('sync.configure.disconnectToSwitch');
    }
    final draft = args['s3_credentials'] as S3DraftCredentials?;
    if (draft == null && current == null) {
      throw const S3SyncException(S3Failure.credentials);
    }
    final Map? head = restoring && args['restored_head'] is Map
        ? args['restored_head'] as Map
        : null;
    final int? generation = restoring && args['restored_generation'] is int
        ? args['restored_generation'] as int
        : null;
    final Map<String, dynamic>? expected = restoring
        ? {
            'expected_vault_id': head?['vault_id'],
            'expected_generation': generation
          }
        : null;
    if (restoring) {
      if (head == null ||
          head['vault_id'] is! String ||
          generation == null ||
          args['restored_etag'] is! String ||
          draft == null) throw _error('sync.errors.locked');
      final live = await agent({'type': 'status'});
      _check(g);
      if (live['unlocked'] != true ||
          live['vault_id'] != head['vault_id'] ||
          live['vault_lock_generation'] != generation)
        throw _error('sync.errors.locked');
    }
    final currentHead =
        await _use(g, t, (store) => store.readHead(), draft: draft);
    if (restoring &&
        (currentHead.isMissing ||
            currentHead.etag != args['restored_etag'] ||
            lockCanonical(jsonDecode(utf8.decode(currentHead.bytes!))) !=
                lockCanonical(head))) {
      throw _error('sync.bootstrap.changed');
    } // read-only; no S3 write probe or cleanup.
    if (draft == null) {
      await _configure(g, _metadata(t));
      return present(_metadata(t));
    }
    final prior = current == null
        ? null
        : await _secure(g, 's3ReadCredentials', t, null, expected);
    await _secure(g, 's3StoreCredentials', t, draft._record, expected);
    try {
      await _configure(g, _metadata(t), head: head, generation: generation);
    } catch (_) {
      // Roll back only the same live session; the OS gate prevents cross-target writes.
      if (g != _generation) throw _error('sync.s3.credentialRetry');
      try {
        await _secure(
            g,
            prior == null ? 's3ForgetCredentials' : 's3StoreCredentials',
            t,
            prior,
            expected);
      } catch (_) {
        throw _error('sync.s3.credentialRetry');
      }
      rethrow;
    }
    return present(_metadata(t));
  }

  Future<Map<String,dynamic>> _remove(int g, AwsS3Target t) async {
    await _bound(g, t);
    final live = await agent({'type':'status'});
    if (live['unlocked']!=true || live['vault_id'] is! String || live['vault_lock_generation'] is! int) throw _error('sync.errors.locked');
    // Rust checks durable pending before detaching. A rejection must never read or mutate the secret slot.
    await _configure(g, null, disconnectLocation:t.location, disconnectSession:{'vault_id':live['vault_id'],'generation':live['vault_lock_generation']});
    try {
      await _secure(g,'s3ForgetCredentials',t,null,{'only_if_unbound':true,'expected_vault_id':live['vault_id'],'expected_generation':live['vault_lock_generation']});
      return {};
    } catch (_) {
      // Never recreate a binding or delete another session's credentials after a successful detach.
      return {'credential_cleanup_pending':true};
    }
  }

  Future<Map<String, dynamic>> invoke(
      String method, Map<String, dynamic> settings,
      [Map<String, dynamic>? arguments]) async {
    final args = arguments ?? {}, g = _generation;
    try {
      if (method == 'webdavBootstrapRead') return await _bootstrapRead(g, args);
      if (method == 's3BootstrapSave')
        return await _save(g, args, restoring: true);
      if (method == 'webdavSave') return await _save(g, args);
      final t = _target(settings);
      await _bound(g, t);
      if (args['location'] != null && args['location'] != t.location) {
        throw const S3SyncException(S3Failure.cancelled);
      }
      if (method == 'webdavRemove') {
        return await _remove(g, t);
      }
      if (method == 'webdavProbe') {
        await _use(g, t, (s) => s.readHead());
        return {'ok': true};
      }
      if (method == 'webdavRead') {
        return await _use(g, t, (store) => _readPair(store, t));
      }
      if (method == 's3ProtectPrevious') {
        final id = args['plan_id'];
        if (id is! String) throw _error('sync.errors.previewExpired');
        Future<Map<String, dynamic>> intent() async {
          await _bound(g, t);
          final r =
              await agent({'type': 'sync_s3_history_intent', 'plan_id': id});
          _check(g);
          return r;
        }

        final plan = await intent();
        if (plan['required'] == false) return {};
        final expected = plan['head'], tag = plan['etag'];
        if (plan['required'] != true || expected is! Map || tag is! String)
          throw _error('sync.s3.protectedHead');
        if (plan['purpose']=='current') {
          return await _use(g,t,(store) async {
            final queries=await store.proofQueries(Uint8List.fromList(utf8.encode(jsonEncode(expected))),archived:false);
            final v=await agent({'type':'sync_s3_verify','proof':{'purpose':'current','reference':id,'etag':tag,...queries}});
            _check(g);if(v['verified']!=true)throw _error('sync.errors.previewExpired');
            return <String,dynamic>{}; // No writes to the bucket, including history.
          });
        }
        Future<void> check() async {
          final p = await intent();
          if (p['required'] != true ||
              p['etag'] != tag ||
              lockCanonical(p['head']) != lockCanonical(expected))
            throw _error('sync.errors.previewExpired');
        }

        return await _use(g, t, (store) async {
          final h = await store.readHead();
          if (h.isMissing ||
              h.etag != tag ||
              lockCanonical(jsonDecode(utf8.decode(h.bytes!))) !=
                  lockCanonical(expected))
            throw const S3SyncException(S3Failure.conflict);
          final history = await SyncCiphertext.create(agent: agent);
          try { await store.protectPrevious(h, check, writeSnapshot: history.writeChunk,
            snapshotSource: () async => _snapshotSource(await SyncCiphertext.inspect(history.ticket, agent: agent))); }
          finally { await history.dispose(); }
          await check();
          final queries = await store.proofQueries(h.bytes!, archived: true);
          final verified = await agent({
            'type': 'sync_s3_verify',
            'proof': {
              'purpose': 'archive',
              'reference': id,
              'etag': tag,
              ...queries
            }
          });
          _check(g);
          if (verified['verified'] != true)
            throw _error('sync.s3.protectedHead');
          return <String, dynamic>{};
        });
      }
      if (method != 'webdavPublish') throw _error('sync.s3.unsupported');
      final proposed = args['head'], base = args['expected_head'];
      if (proposed is! Map || (base != null && base is! Map)) {
        throw const S3SyncException(S3Failure.invalidObject);
      }
      if (proposed['parent'] != (base as Map?)?['revision']) {
        throw const S3SyncException(S3Failure.conflict);
      }
      final encoded = Uint8List.fromList(utf8.encode(jsonEncode(proposed)));
      Future<void> guard() async {
        await _bound(g, t);
        final v = await agent({
          'type': 'sync_publish_authorize',
          'location': t.location,
          'head': proposed
        });
        _check(g);
        if (v['authorized'] != true) {
          throw const S3SyncException(S3Failure.forbidden);
        }
        if (v['preserve_previous'] is! bool) {
          throw const S3SyncException(S3Failure.invalidObject);
        }
        if (v['preserve_previous'] == true &&
            base != null &&
            (base['mac'] is! String ||
                v['s3_protected_parent'] != base['mac'])) {
          throw const S3SyncException(S3Failure.protectedHistory);
        }
      }

      await guard();
      return await _use(g, t, (s) async {
        Future<Map<String, dynamic>> confirm(S3HeadObservation h) async {
          final queries = await s.proofQueries(encoded, archived: false);
          final verified = await agent({
            'type': 'sync_s3_verify',
            'proof': {
              'purpose': 'published',
              'reference': proposed['revision'],
              'etag': h.etag,
              ...queries
            }
          });
          _check(g);
          if (verified['verified'] != true)
            throw _error('sync.s3.confirmPending');
          return {'published': true, 'etag': h.etag};
        }

        if (args['resume'] == true) {
          // Ambiguous write: no PUT, no local ACK until both remote objects are proven present.
          try {
            final h = await s.confirmPrepared(encoded);
            await guard();
            return await confirm(h);
          } on S3SyncException catch (e) {
            if (e.code == S3Failure.conflict) return {'published': false};
            rethrow;
          }
        }
        final file = args['ovb_file'] == null ? null : await SyncCiphertext.inspect(args['ovb_file'], agent: agent);
        final raw = args['ovb'];
        Uint8List? bytes;
        if (file == null) {
          if (raw is! String || raw.isEmpty ||
              raw.length > ((AwsS3VaultStore.maxSnapshotBytes + 2) ~/ 3) * 4) {
            throw const S3SyncException(S3Failure.tooLarge);
          }
          try { bytes = base64Decode(raw); }
          on FormatException { throw const S3SyncException(S3Failure.invalidObject); }
        } else if (raw != null) {
          throw const S3SyncException(S3Failure.invalidObject);
        }
        final h = await s.readHead();
        if (h.etag != args['etag'] ||
            (h.isMissing
                ? base != null
                : lockCanonical(jsonDecode(utf8.decode(h.bytes!))) !=
                    lockCanonical(base))) {
          throw const S3SyncException(S3Failure.conflict);
        }
        final verified = await s.publishPrepared(
            expected: h,
            preparedHead: encoded,
            encryptedSnapshot: bytes,
            snapshotFile: file == null ? null : _snapshotSource(file),
            authorize: (_, __) => guard());
        return await confirm(verified);
      });
    } on S3SyncException catch (e) {
      throw _error(switch (e.code) {
        S3Failure.configuration => 'sync.errors.configuration',
        S3Failure.credentials => 'sync.s3.credentialsError',
        S3Failure.forbidden => 'sync.errors.forbidden',
        S3Failure.conflict => 'sync.s3.changed',
        S3Failure.cancelled => 'sync.errors.locked',
        S3Failure.tooLarge => 'sync.s3.size',
        S3Failure.invalidObject ||
        S3Failure.missingSnapshot =>
          'sync.errors.integrity',
        S3Failure.protectedHistory => 'sync.s3.protectedPending',
        S3Failure.writeUnconfirmed => 'sync.s3.uncertain',
        S3Failure.unavailable => 'sync.errors.network',
      });
    }
  }
}
