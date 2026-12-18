import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:flutter/services.dart';
import 'agent_bridge.dart';
import 'cloud_channel_transport.dart';
import 'sync_ciphertext.dart';
import 'remote_lock.dart' show lockCanonical;

const revisionProvider = 'revision_cloud';
const cloudPlatform = MethodChannel('credpivot/agent');
typedef RevAgent = Future<Map<String, dynamic>> Function(Map<String, dynamic>);
typedef CloudNative = Future<dynamic> Function(String, Map<String, dynamic>);
const _none = <String, dynamic>{};
Map<String, dynamic> fromMap(Object? m) =>
    m is Map ? Map<String, dynamic>.from(m) : cloudFail('integrity');
Map<String, dynamic> parseHead(Uint8List b) {
  if (b.isEmpty || b.length > maxCloudHead) cloudFail('size');
  Map<String, dynamic> h;
  try {
    h = fromMap(jsonDecode(utf8.decode(b)));
  } catch (_) {
    cloudFail('integrity');
  }
  final key = h['snapshot'];
  if (h['format'] != 'credpivot-sync' ||
      key is! String ||
      !key.startsWith('snapshots/') ||
      !RegExp(r'^[a-f0-9]{64}$').hasMatch(h['sha256']?.toString() ?? '') ||
      !RegExp(r'^[a-f0-9]{64}$').hasMatch(h['mac']?.toString() ?? ''))
    cloudFail('integrity');
  checkKey(key);
  return h;
}

String boundRevision(String value) =>
    '"' + cloudDigest(utf8.encode(value)) + '"';

final class RevisionVault {
  RevisionVault(this.store, {this.agent, this.bootstrap = false});
  final RevisionStore store;
  final RevAgent? agent;
  final bool bootstrap;
  Future<Map<String, dynamic>> pair(String location, {bool digestOnly = false}) async {
    final first = await store.get('head.json', maxCloudHead);
    if (first == null) return {'empty': true, 'location': location};
    final h = parseHead(first.bytes);
    final file = digestOnly ? null : await SyncCiphertext.create(empty: bootstrap, agent: agent);
    try {
      final blob = await store.get(h['snapshot'] as String, maxCloudBlob,
          outputFile: file, digest: digestOnly);
      if (blob == null || blob.size == 0 || blob.digest != h['sha256']) cloudFail('integrity');
      final check = await store.get('head.json', maxCloudHead);
      if (check == null || check.revision != first.revision || check.digest != first.digest)
        cloudFail('conflict');
      return {
        'location': location, 'head': h, 'etag': check.revision,
        if (file != null) 'remote_file': file.ticket,
        'remote_bytes': blob.size,
      };
    } catch (_) { await file?.dispose(); rethrow; }
  }

  Future<void> snapshot(
      String key, Uint8List bytes, Future<void> Function() guard, {SyncCiphertext? file}) async {
    if (file != null && file.sha256Hex == null) cloudFail('integrity');
    var conflicted = false;
    try {
      await store.put(key, bytes, null, guard, bodyFile: file);
    } on CloudProblem catch (e) {
      if (e.code != 'conflict') rethrow;
      conflicted = true;
    }
    // A successful PUT is not proof of its contents; do not publish a Head before readback.
    final existing = await store.get(key, maxCloudBlob, digest: true);
    if (existing == null || existing.size != (file?.bytes ?? bytes.length) ||
        existing.digest != (file?.sha256Hex ?? cloudDigest(bytes))) cloudFail(conflicted ? 'conflict' : 'integrity');
    await guard();
  }

  Future<void> archive(
      Map expected, String proofTag, Future<void> Function() guard) async {
    final current = await store.get('head.json', maxCloudHead);
    if (current == null ||
        boundRevision(current.revision) != proofTag ||
        lockCanonical(parseHead(current.bytes)) != lockCanonical(expected))
      cloudFail('conflict');
    final file = await SyncCiphertext.create(agent: agent);
    try {
      final blob = await store.get(expected['snapshot'] as String, maxCloudBlob, outputFile: file);
      if (blob == null || blob.digest != expected['sha256']) cloudFail('integrity');
      final checked = await SyncCiphertext.inspect(file.ticket, agent: agent);
      if (checked.sha256Hex != blob.digest) cloudFail('integrity');
      final base = 'history/protected/v1/${expected['mac']}';
      Future<void> ensure(String k, Uint8List bytes, int limit, {SyncCiphertext? source}) async {
        Future<bool> checkExisting() async {
          final r = await store.get(k, limit, digest: source != null);
          if (r == null) return false;
          if (r.digest != (source?.sha256Hex ?? cloudDigest(bytes))) cloudFail('conflict');
          return true;
        }
        if (await checkExisting()) return;
        try {
          await store.put(k, bytes, null, guard, bodyFile: source);
        } on CloudProblem catch (e) {
          if (e.code == 'uncertain') { await checkExisting(); rethrow; }
          if (e.code != 'conflict') rethrow;
        }
        if (!await checkExisting()) cloudFail('uncertain');
      }
      await ensure('$base/snapshot.ovb', Uint8List(0), maxCloudBlob, source: checked);
      await ensure('$base/head.json', current.bytes, maxCloudHead);
      final end = await store.get('head.json', maxCloudHead);
      if (end == null || end.revision != current.revision || end.digest != current.digest)
        cloudFail('conflict');
    } finally { await file.dispose(); }
  }

  Future<Map<String, dynamic>> publish(
      Map args, String loc, Future<void> Function() guard) async {
    final proposed = fromMap(args['head']), expected = args['expected_head'];
    if (expected != null && expected is! Map ||
        proposed['parent'] != (expected is Map ? expected['revision'] : null))
      cloudFail('conflict');
    final encoded = Uint8List.fromList(utf8.encode(jsonEncode(proposed)));
    parseHead(encoded);
    if (args['resume'] == true) {
      final live = await pair(loc, digestOnly: true);
      if (lockCanonical(live['head']) != lockCanonical(proposed))
        return {'published': false};
      await guard();
      return {'published': true, 'etag': live['etag']};
    }
    final file = args['ovb_file'] == null ? null : await SyncCiphertext.inspect(args['ovb_file'], agent: agent);
    final raw = args['ovb'];
    var bytes = Uint8List(0);
    if (file == null) {
      if (raw is! String || raw.isEmpty || raw.length > ((maxCloudBlob + 2) ~/ 3) * 4) cloudFail('size');
      bytes = base64Decode(raw);
      if (bytes.isEmpty || bytes.length > maxCloudBlob || cloudDigest(bytes) != proposed['sha256']) cloudFail('integrity');
    } else if (raw != null || file.sha256Hex != proposed['sha256']) {
      cloudFail('integrity');
    }
    final old = await store.get('head.json', maxCloudHead);
    if (old?.revision != args['etag'] ||
        lockCanonical(old == null ? null : parseHead(old.bytes)) !=
            lockCanonical(expected)) cloudFail('conflict');
    await snapshot(proposed['snapshot'] as String, bytes, guard, file: file);
    await store.put('head.json', encoded, old?.revision, guard);
    final readback = await pair(loc, digestOnly: true);
    if (lockCanonical(readback['head']) != lockCanonical(proposed))
      cloudFail('conflict');
    await guard();
    return {'published': true, 'etag': readback['etag']};
  }
}

final class DeviceCloudStore implements RevisionStore {
  DeviceCloudStore(this.native, this.context);
  final CloudNative native;
  final Map<String, dynamic> context;
  Future<Map<String, dynamic>> _call(
      String method, Map<String, dynamic> args) async {
    try {
      return fromMap(await native(method, {...context, ...args}));
    } on PlatformException catch (e) {
      throw CloudProblem(e.code);
    }
  }

  @override
  Future<RevisionObject?> get(String key, int limit, {SyncCiphertext? outputFile, bool digest = false}) async {
    checkKey(key);
    if ((outputFile != null || digest) && !key.endsWith('.ovb')) cloudFail('integrity');
    final r = await _call('cloudKitRead', {'key': key,
      if (outputFile != null) 'output_file': outputFile.ticket,
      if (digest) 'digest_only': true});
    if (r['missing'] == true) return null;
    final b = r['bytes'], v = r['revision'];
    if (v is! String || v.isEmpty || v.length > 256) cloudFail('integrity');
    if (outputFile != null || digest) {
      final hash = r['digest'], size = r['byte_count'];
      if (hash is! String || !RegExp(r'^[a-f0-9]{64}$').hasMatch(hash) ||
          size is! int || size == 0 || size > limit) cloudFail('integrity');
      return RevisionObject(Uint8List(0), v, digest: hash, transferredBytes: size);
    }
    if (b is! Uint8List || b.isEmpty || b.length > limit) cloudFail('integrity');
    return RevisionObject(b, v);
  }

  @override
  Future<void> put(String key, Uint8List bytes, String? expected,
      Future<void> Function() guard, {SyncCiphertext? bodyFile}) async {
    checkKey(key);
    if (bodyFile != null && (bytes.isNotEmpty || !key.endsWith('.ovb'))) cloudFail('integrity');
    await guard();
    await _call('cloudKitPut', {
      'key': key,
      if (bodyFile == null) 'bytes': bytes else 'body_file': bodyFile.ticket,
      if (expected != null) 'expected': expected
    });
  }
}

final class RevisionCloud {
  RevisionCloud(this.agent, this.native, {CloudWire Function()? transport})
      : wire = transport ?? CloudWire.new;
  static final instance = RevisionCloud(
      (r) async => AgentBridge.payloadOf(await AgentBridge.request(r)),
      (m, a) => cloudPlatform.invokeMethod<dynamic>(m, a));
  final RevAgent agent;
  final CloudNative native;
  final CloudWire Function() wire;
  final _active = <CloudWire>{};
  int _epoch = 0;
  void cancel() {
    _epoch++;
    for (final w in _active.toList()) {
      w.close();
    }
  }

  static Map<String, dynamic> metadata(Map m) {
    final c = m['channel'], a = m['app'], o = m['owner'];
    if (c != 'dropbox' && c != 'cloudkit' ||
        a is! String ||
        o is! String ||
        a.isEmpty ||
        o.isEmpty ||
        a.length > 180 ||
        o.length > 180) cloudFail('identity');
    final l = localBinding(RemoteChannel.values.byName(c as String), a, o);
    if (m['location'] != null && m['location'] != l) cloudFail('identity');
    return {'channel': c, 'app': a, 'owner': o, 'location': l};
  }

  static Map<String, dynamic> present(Map m) => {
        ...metadata(m),
        'provider': revisionProvider,
        'root': m['channel'] == 'cloudkit'
            ? 'iCloud · CloudKit'
            : 'Dropbox · App Folder',
        'automatic': false,
        'writes_paused': false,
        'interval_seconds': 300
      };
  Future<Map<String, dynamic>> invoke(String method, Map settings,
      [Map? arguments]) async {
    final args = arguments ?? _none,
        isSave = method == 'webdavSave' || method == 's3BootstrapSave',
        fresh = method == 'webdavBootstrapRead',
        restoring = method == 's3BootstrapSave';
    final m = metadata(isSave || fresh ? args : settings),
        c = m['channel'],
        loc = m['location'] as String,
        epoch = _epoch;
    final w = wire();
    _active.add(w);
    try {
      final begin = await agent({'type': 'status'}),
          gen = begin['vault_lock_generation'];
      if (gen is! int) cloudFail('cancelled');
      Future<void> check() async {
        final s = await agent({'type': 'status'});
        if (epoch != _epoch ||
            w.closed ||
            gen != s['vault_lock_generation'] ||
            (fresh
                ? (s['vault_exists'] != false || s['unlocked'] != false)
                : s['unlocked'] != true || s['vault_id'] != begin['vault_id']))
          cloudFail('cancelled');
      }

      await check();
      final cfg = await agent({'type': 'app_settings_get'});
      if ((cfg['warning']?.toString() ?? '').isNotEmpty) cloudFail('identity');
      final app = fromMap(cfg['settings']), old = app[revisionProvider];
      if (!fresh &&
          (app['aws_s3'] != null ||
              app['webdav'] != null ||
              app['google_drive'] != null ||
              old != null && metadata(old as Map)['location'] != loc ||
              !isSave && old == null)) cloudFail('identity');
      if (args['location'] != null && args['location'] != loc)
        cloudFail('identity');
      final sec = {
        'location': loc,
        'expected_generation': gen,
        'expected_vault_id': begin['vault_id']
      };
      Future<String?> readSecret() async =>
          await native('cloudReadCredential', sec) as String?;
      Future<void> setSecret(String? token) async {
        await native(
            token == null ? 'cloudForgetCredential' : 'cloudStoreCredential',
            {...sec, if (token != null) 'record': token});
      }

      if (method == 'webdavRemove') {
        // Do not read, revoke or delete any credential until Rust accepts this exact binding.
        await check();
        final saved = await agent({'type':'sync_revision_cloud_configure','settings':null,'disconnect_location':loc,'disconnect_session':{'vault_id':begin['vault_id'],'generation':gen}});
        if (saved['saved'] != true) cloudFail('identity');
        if (c == 'dropbox') {
          try {
            await check();
            await native('cloudForgetCredential',{...sec,'only_if_unbound':true});
          } catch (_) { return {'credential_cleanup_pending':true}; }
        }
        return {};
      }
      late RevisionStore store;
      CloudTokens? token;
      if (c == 'dropbox') {
        final oauth = PublicClient(RemoteChannel.dropbox, m['app'] as String);
        token = args['cloud_session'] as CloudTokens?;
        if (token == null) {
          if (fresh || old == null) cloudFail('auth');
          final ref = await readSecret();
          if (!CloudTokens.safeToken(ref)) cloudFail('auth');
          token = await oauth.renew(w, ref!);
          if (token.refresh != ref) {
            await check();
            await setSecret(token.refresh);
          }
        }
        final db = DropboxStore(w, token.access);
        if (await db.owner() != m['owner']) cloudFail('identity');
        store = db;
      } else {
        if (!Platform.isMacOS) cloudFail('capability');
        final ctx = {...m, 'bootstrap': fresh, 'generation': gen};
        if (await native('cloudKitIdentity', ctx) != m['owner'])
          cloudFail('identity');
        store = DeviceCloudStore(native, ctx);
      }
      await check();
      final vault = RevisionVault(store, agent: agent, bootstrap: fresh);
      if (isSave) {
        final current = await store.get('head.json', maxCloudHead);
        if (restoring &&
            (args['restored_generation'] != gen ||
                current == null ||
                current.revision != args['restored_etag'] ||
                lockCanonical(parseHead(current.bytes)) !=
                    lockCanonical(args['restored_head']) ||
                args['restored_head'] is! Map ||
                args['restored_head']['vault_id'] != begin['vault_id']))
          cloudFail('conflict');
        final oldToken =
            c == 'dropbox' && old != null ? await readSecret() : null;
        await check();
        if (token != null) await setSecret(token.refresh);
        try {
          await check();
          final saved = await agent({
            'type': 'sync_revision_cloud_configure',
            'settings': m,
            if (restoring) 'bootstrap_head': args['restored_head'],
            if (restoring) 'bootstrap_generation': gen
          });
          if (saved['saved'] != true) cloudFail('identity');
        } catch (_) {
          if (token != null) {
            await check();
            await setSecret(oldToken);
          }
          rethrow;
        }
        return present(m);
      }
      if (method == 'webdavBootstrapRead' || method == 'webdavRead') {
        final p = await vault.pair(loc);
        try { await check(); return p; }
        catch (_) { await SyncCiphertext.release(p['remote_file'], agent: agent); rethrow; }
      }
      if (method == 'webdavProbe') {
        await store.get('head.json', maxCloudHead);
        await check();
        return {'ok': true};
      }
      Future<void> verify(String purpose, String id, String tag) async {
        await check();
        final v = await agent({
          'type': 'sync_s3_verify',
          'proof': {
            'purpose': purpose,
            'reference': id,
            'etag': tag,
            'provider': c,
            if (token != null) 'refresh_grant': token.refresh
          }
        });
        await check();
        if (v['verified'] != true) cloudFail('uncertain');
      }

      if (method == 's3ProtectPrevious') {
        final id = args['plan_id'];
        if (id is! String) cloudFail('conflict');
        Future<Map<String, dynamic>> intent() async {
          await check();
          return await agent({'type': 'sync_s3_history_intent', 'plan_id': id});
        }

        final p = await intent();
        if (p['required'] == false) return {};
        final h = p['head'], etag = p['etag'];
        if (p['purpose']=='current') {
          if (p['required']!=true || h is! Map || etag is! String) cloudFail('conflict');
          await verify('current',id,etag); // No archive/upload/ACK for a read-only plan.
          return {};
        }
        if (p['required'] != true || h is! Map || etag is! String)
          cloudFail('protected');
        Future<void> guard() async {
          final x = await intent();
          if (x['required'] != true ||
              x['etag'] != etag ||
              lockCanonical(x['head']) != lockCanonical(h))
            cloudFail('conflict');
        }

        await vault.archive(h, etag, guard);
        await guard();
        await verify('archive', id, etag);
        return {};
      }
      if (method == 'webdavPublish') {
        Future<void> guard() async {
          await check();
          final v = await agent({
            'type': 'sync_publish_authorize',
            'location': loc,
            'head': args['head']
          });
          if (v['authorized'] != true ||
              v['preserve_previous'] == true &&
                  args['expected_head'] != null &&
                  v['s3_protected_parent'] != args['expected_head']['mac'])
            cloudFail('protected');
          await check();
        }

        await guard();
        final r = await vault.publish(args, loc, guard);
        if (r['published'] == true) {
          await verify('published', args['head']['revision'] as String,
              boundRevision(r['etag'] as String));
        }
        return r;
      }
      cloudFail('unsupported');
    } on CloudProblem catch (e) {
      throw PlatformException(
          code: 'sync.cloud.' + e.code, message: cloudReason(e.code));
    } finally {
      _active.remove(w);
      w.close();
    }
  }
}

String cloudReason(String code) => switch (code) {
      'auth' || 'denied' => '未获账户授权或授权已过期。请核对应用身份及最小权限。',
      'client' => '请配置有效的公开应用 ID，不要输入 client secret。',
      'callback' => '本机回调端口不可用。关闭其他授权窗口后重试。',
      'browser' => '未能打开系统浏览器。',
      'conflict' => '云端已变化，未覆盖。请重新读取并预览。',
      'identity' => '云端账户、应用或本机绑定不一致。',
      'integrity' => '加密文件或入口不完整。',
      'staging' => '无法取得或清理本应用的临时密文目录。请先结束正在进行的传输，再重试。',
      'downloadLink' => 'OneDrive 未返回可用的临时下载链接，或链接已过期。请刷新后重试。',
      'size' => '文件超过本渠道 64 MiB 上限。',
      'protected' => '旧保险库云归档无法独立核验；未应用此次变更。',
      'uncertain' => '无法确认最终写入。请只读核对，不要重复覆盖。',
      'cancelled' => '会话已取消或锁定。',
      'capability' => '此构建未配置可用的 macOS 私有 CloudKit 容器。',
      'unsupported' => '此渠道不支持该操作。',
      _ => '云端操作未完成。请重新检查连接。'
    };
