import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:credpivot_macos/cloud_channel_transport.dart';
import 'package:credpivot_macos/cloud_revision_sync.dart';
import 'package:credpivot_macos/sync_ciphertext.dart';
import 'package:credpivot_macos/agent_bridge.dart' show AgentException;
import 'package:credpivot_macos/onedrive_backups.dart';
import 'package:flutter/material.dart';
import 'package:credpivot_macos/cloud_channel_setup.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

Uint8List bytes(String s) => Uint8List.fromList(utf8.encode(s));
http.Response js(Object value, [int status = 200]) =>
    http.Response(jsonEncode(value), status);
Matcher failure(String code) =>
    throwsA(isA<CloudProblem>().having((e) => e.code, 'code', code));
Future<void> ok() async {}
Map<String, dynamic> head(String rev, List<int> b, [String? parent]) => {
      'format': 'credpivot-sync',
      'revision': rev,
      'parent': parent,
      'mac': 'ab' * 32,
      'sha256': cloudDigest(b),
      'snapshot': 'snapshots/credpivot_$rev.ovb',
      'vault_id': '1'
    };

final class DropFixture {
  final bodies = <String, Uint8List>{}, versions = <String, String>{};
  final requests = <http.Request>[];
  int epoch = 0;
  String account = 'dbid:synthetic-owner';
  bool denied = false, drop = false, corruptSnapshot = false;
  Future<void> Function()? pause;
  Future<http.Response> run(http.Request r) async {
    requests.add(r);
    expect(r.followRedirects, false);
    if (r.url.host == 'api.dropboxapi.com') {
      if (r.url.path == '/oauth2/token')
        return js({'access_token': 'fixture-access', 'token_type': 'bearer'});
      expect(r.url.path, '/2/users/get_current_account');
      return js({'account_id': account});
    }
    expect(r.url.host, 'content.dropboxapi.com');
    expect(r.headers['authorization'], 'Bearer fixture-access');
    final a = jsonDecode(r.headers['dropbox-api-arg']!) as Map,
        k = a['path'] as String;
    if (denied)
      return js({
        'error': {'.tag': 'no_permission'}
      }, 403);
    Map m() => {'path_lower': k, 'size': bodies[k]!.length, 'rev': versions[k]};
    if (r.url.path.endsWith('/download')) {
      if (pause != null) await pause!();
      return bodies[k] == null
          ? js({
              'error': {
                '.tag': 'path',
                'path': {'.tag': 'not_found'}
              }
            }, 409)
          : http.Response.bytes(bodies[k]!, 200,
              headers: {'dropbox-api-result': jsonEncode(m())});
    }
    expect(r.url.path, '/2/files/upload');
    expect(a['autorename'], false);
    expect(a['strict_conflict'], true);
    final mode = a['mode'];
    if (mode == 'add' && bodies[k] != null ||
        mode is Map &&
            (mode['.tag'] != 'update' || mode['update'] != versions[k]))
      return js({
        'error': {
          '.tag': 'path',
          'reason': {'.tag': 'conflict'},
          'upload_session_id': 'fixture'
        }
      }, 409);
    bodies[k] = Uint8List.fromList(r.bodyBytes);
    if (corruptSnapshot && k.endsWith('.ovb')) bodies[k]![0] ^= 1;
    versions[k] = (++epoch).toRadixString(16).padLeft(12, '0');
    if (drop) {
      drop = false;
      throw const SocketException('lost test response');
    }
    return js(m());
  }

  int get writes =>
      requests.where((r) => r.url.path.endsWith('/upload')).length;
  DropboxStore store() {
    final w = CloudWire(MockClient(run));
    addTearDown(w.close);
    return DropboxStore(w, 'fixture-access');
  }
}

final class CipherFixture {
  Directory? root;
  int serial = 0;
  final files = <String, File>{};
  Future<Map<String, dynamic>> agent(Map<String, dynamic> q) async {
    if (q['type'] == 'status') return {'vault_lock_generation': 1};
    if (q['type'] == 'sync_ciphertext_begin') {
      if (root == null) {
        root = await Directory.systemTemp.createTemp('credpivot-revision-file-test-');
        addTearDown(() async { await root!.delete(recursive: true); });
      }
      final id = 'file-${++serial}', file = await File('${root!.path}/$serial.ovb').create();
      files[id] = file;
      return {'file': {'id': id, 'generation': q['generation'] ?? 1}, 'path': file.path, 'bytes': 0};
    }
    final id = (q['file'] as Map)['id'] as String;
    if (q['type'] == 'sync_ciphertext_write') {
      final file = files[id]!, output = await file.open(mode: FileMode.append);
      try {
        expect(await output.length(), q['offset']);
        await output.writeFrom(base64Decode(q['bytes'] as String));
      } finally { await output.close(); }
      return {'written': true};
    }
    if (q['type'] == 'sync_ciphertext_read') {
      final data = await files[id]!.readAsBytes(), offset = q['offset'] as int, length = q['length'] as int;
      expect(data.length, q['expected_bytes']); expect(length, lessThanOrEqualTo(64 * 1024));
      return {'bytes': base64Encode(data.sublist(offset, offset + length))};
    }
    if (q['type'] == 'sync_ciphertext_inspect') {
      final b = await files[id]!.readAsBytes();
      return {'file': q['file'], 'path': files[id]!.path, 'bytes': b.length, 'sha256': cloudDigest(b)};
    }
    if (q['type'] == 'sync_ciphertext_end') { await files.remove(id)?.delete(); return {'released': true}; }
    throw StateError('unexpected file ticket operation');
  }
}

final class CkFixture {
  final tickets = CipherFixture();
  final values = <String, RevisionObject>{};
  final calls = <String>[];
  int version = 0;
  bool changed = false;
  Future<dynamic> native(String op, Map<String, dynamic> a) async {
    calls.add(op);
    if (a['owner'] != 'synthetic-owner' || a['app'] != 'iCloud.fixture')
      throw PlatformException(code: 'identity');
    final k = a['key'] as String;
    if (op == 'cloudKitRead') {
      final v = values[k];
      if (v == null) return {'missing': true};
      if (a['output_file'] != null || a['digest_only'] == true) {
        if (a['output_file'] is Map) {
          await tickets.files[(a['output_file'] as Map)['id']]!.writeAsBytes(v.bytes);
        }
        return {'revision': v.revision, 'digest': cloudDigest(v.bytes), 'byte_count': v.bytes.length};
      }
      return {'revision': v.revision, 'bytes': v.bytes};
    }
    expect(op, 'cloudKitPut');
    if (a['bootstrap'] == true) throw PlatformException(code: 'cancelled');
    final before = values[k];
    if (changed || before?.revision != a['expected'])
      throw PlatformException(code: 'conflict');
    final data = a['body_file'] is Map
        ? await tickets.files[(a['body_file'] as Map)['id']]!.readAsBytes()
        : a['bytes'] as Uint8List;
    if (a['body_file'] != null) expect(a.containsKey('bytes'), false);
    values[k] = RevisionObject(data, 'ck-' + (++version).toString());
    return {'revision': values[k]!.revision};
  }

  DeviceCloudStore create() => DeviceCloudStore(native, {
        'owner': 'synthetic-owner',
        'app': 'iCloud.fixture',
        'bootstrap': false,
        'generation': 1
      });
}

final class GraphFixture {
  final requests = <http.Request>[];
  Uint8List? data;
  String name = '', tag = '"1"';
  int sessions = 0;
  bool finalConflict = false, lost = false, permission = false, tamper = false, noLink=false, expired=false, changedOnDownload=false;
  final upload = Uri.parse('https://fixture.up.1drv.com/session/synthetic'),
      download = Uri.parse('https://unit.files.1drv.com/synthetic');
  final parts = <int>[];
  Map obj() => {
        'name': name,
        'id': 'item!1',
        'eTag': tag,
        'size': data!.length,
        'file': {},
        'parentReference': {'id': 'root!1', 'driveId': 'drive1'},
        '@microsoft.graph.downloadUrl': download.toString()
      };
  Future<http.Response> run(http.Request r) async {
    requests.add(r);
    expect(r.followRedirects, false);
    if (r.url == upload) {
      expect(r.headers.containsKey('authorization'), false);
      expect(r.method, 'PUT');
      final m = RegExp(r'^bytes (\d+)-(\d+)/(\d+)$')
          .firstMatch(r.headers['content-range']!)!;
      final start = int.parse(m[1]!),
          end = int.parse(m[2]!),
          len = int.parse(m[3]!);
      expect(start, parts.length);
      parts.addAll(r.bodyBytes);
      if (end + 1 < len)
        return js({
          'nextExpectedRanges': ['${end + 1}-']
        }, 202);
      if (finalConflict)
        return js({
          'error': {'code': 'nameAlreadyExists'}
        }, 409);
      data = Uint8List.fromList(parts);
      if (lost) throw const SocketException('lost synthetic final response');
      return js({'id': 'item!1', 'name': name, 'size': data!.length}, 201);
    }
    if (r.url == download) {
      expect(r.headers.containsKey('authorization'), false);
      if(expired)return js({},403);
      if(changedOnDownload)tag='"2"';
      return http.Response.bytes(tamper ? bytes('OVB1bad') : data!, 200);
    }
    expect(r.url.host, 'graph.microsoft.com');
    expect(r.headers['authorization'], 'Bearer fixture');
    if (permission)
      return js({
        'error': {'code': 'accessDenied'}
      }, 403);
    if (r.url.path.endsWith('/approot'))
      return js({
        'id': 'root!1',
        'folder': {},
        'parentReference': {'driveId': 'drive1'}
      });
    if (r.url.path.endsWith('/children'))
      return js({
        'value': [if (data != null) obj()]
      });
    if (r.url.path.endsWith('/createUploadSession')) {
      name = (jsonDecode(r.body)['item']['name']) as String;
      expect(jsonDecode(r.body)['item']['@microsoft.graph.conflictBehavior'],
          'fail');
      expect(r.method, 'POST');
      parts.clear();
      sessions++;
      return js({'uploadUrl': upload.toString()});
    }
    return data == null
        ? js({
            'error': {'code': 'itemNotFound'}
          }, 404)
        : js({...obj()}..removeWhere((k,v)=>k=='@microsoft.graph.downloadUrl' && (noLink || !(r.url.queryParameters[r'$select']??'').split(',').contains(k))));
  }

  OneDriveBackups create() {
    final w = CloudWire(MockClient(run));
    addTearDown(w.close);
    return OneDriveBackups(w, 'fixture');
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test('upload reads bounded ticket chunks and validates the original digest', () async {
    final fixture = CipherFixture(), calls = <Map<String,dynamic>>[];
    Future<Map<String,dynamic>> agent(Map<String,dynamic> q) async { calls.add(q); return fixture.agent(q); }
    final file = await SyncCiphertext.create(agent: agent);
    final payload = [79,86,66,49,...List.generate(150000, (i) => i % 251)];
    await fixture.files[file.ticket['id']]!.writeAsBytes(payload);
    final checked = await SyncCiphertext.inspect(file.ticket, agent: agent);
    try {
      final actual = await checked.openRead().fold<List<int>>([], (all, chunk) => all..addAll(chunk));
      expect(actual, payload);
      final reads = calls.where((q) => q['type']=='sync_ciphertext_read').toList();
      expect(reads.length, 3);
      expect(reads.map((q) => q['offset']), [0,65536,131072]);
      for (final q in reads) { expect(q['length'], lessThanOrEqualTo(65536)); expect(q['expected_bytes'], payload.length); expect(q.containsKey('path'), false); }
    } finally { await checked.dispose(); }
  });
  test('native rejection after replacement never falls back to opening the upload pathname', () async {
    final fixture = CipherFixture(); var reject = false, reads = 0;
    Future<Map<String,dynamic>> agent(Map<String,dynamic> q) async {
      if (q['type']=='sync_ciphertext_read') { reads++; if (reject) throw AgentException('vault','sync.cloud.staging'); }
      return fixture.agent(q);
    }
    final file = await SyncCiphertext.create(agent:agent), payload=bytes('OVB1 original private ciphertext');
    final original = fixture.files[file.ticket['id']]!;
    await original.writeAsBytes(payload);
    final checked = await SyncCiphertext.inspect(file.ticket,agent:agent);
    final saved = await original.rename('${original.path}.original');
    final replacement = await File(checked.path).writeAsBytes(List.filled(payload.length,120));
    fixture.files[file.ticket['id']] = saved; reject=true;
    try {
      await expectLater(checked.openRead().drain<void>(), throwsA(isA<AgentException>()));
      expect(reads,1); expect(await replacement.readAsBytes(), List.filled(payload.length,120));
    } finally { await checked.dispose(); }
  });
  test('changed bytes during ticket upload cannot publish Dropbox Head', () async {
    final fixture=CipherFixture(), remote=DropFixture(); var changed=false;
    Future<Map<String,dynamic>> agent(Map<String,dynamic> q) async {
      if (q['type']=='sync_ciphertext_read' && !changed) {
        changed=true; final file=fixture.files[(q['file'] as Map)['id']]!, data=await file.readAsBytes();
        data[0]^=1; await file.writeAsBytes(data);
      }
      return fixture.agent(q);
    }
    final file=await SyncCiphertext.create(agent:agent), payload=bytes('OVB1 verified before upload');
    await fixture.files[file.ticket['id']]!.writeAsBytes(payload);
    await expectLater(RevisionVault(remote.store(),agent:agent).publish({'head':head('new',payload),'ovb_file':file.ticket},'loc',ok),failure('uncertain'));
    expect(changed,true); expect(remote.bodies.containsKey(DropboxStore.name('head.json')),false);
  });
  for (final previous in [false,true]) {
    test('successful corrupt snapshot PUT never advances Dropbox Head (previous=$previous)', () async {
      final fixture=DropFixture()..corruptSnapshot=true, store=fixture.store();
      final oldPayload=bytes('OVB1 old snapshot'), oldHead=head('old',oldPayload);
      if (previous) { fixture.bodies[DropboxStore.name('head.json')]=bytes(jsonEncode(oldHead)); fixture.versions[DropboxStore.name('head.json')]='000000000abc'; }
      final baseline=await store.get('head.json',maxCloudHead), payload=bytes('OVB1 new snapshot');
      expect(baseline==null,!previous);
      final args={'head':head('new',payload,previous ? 'old':null),'ovb':base64Encode(payload),
        if(previous) 'expected_head':oldHead, if(previous) 'etag':baseline!.revision};
      await expectLater(RevisionVault(store).publish(args,'loc',ok),failure('integrity'));
      expect(fixture.bodies[DropboxStore.name('head.json')],baseline?.bytes);
      expect(fixture.versions[DropboxStore.name('head.json')],previous ? '000000000abc':null);
      expect(fixture.requests.where((q)=>q.url.path.endsWith('/upload') &&
        (jsonDecode(q.headers['dropbox-api-arg']!) as Map)['path']==DropboxStore.name('head.json')),isEmpty);
    });
  }
  for (final mode in ['unread failure', 'midstream failure', 'paused cancellation']) {
    test('cloud file upload terminates after $mode', () async {
      // 在上传体订阅前失败，或停在首块后失败/取消；不能等待全长上传超时。
      final fixture = CipherFixture();
      final allocated = await SyncCiphertext.create(agent: fixture.agent);
      await File(allocated.path).writeAsBytes([79,86,66,49,...List.generate(256 * 1024, (i) => i % 256)]);
      final file = await SyncCiphertext.inspect(allocated.ticket, agent: fixture.agent);
      final entered = Completer<void>();
      StreamIterator<List<int>>? reader;
      final wire = CloudWire(MockClient.streaming((request, body) async {
        if (mode != 'unread failure') {
          reader = StreamIterator(body);
          expect(await reader!.moveNext(), isTrue);
        }
        entered.complete();
        if (mode == 'paused cancellation') {
          await (request as http.Abortable).abortTrigger;
          throw http.RequestAbortedException(request.url);
        }
        throw http.ClientException('synthetic connection failure');
      }));
      try {
        final result = expectLater(wire.req('POST', Uri.https('content.dropboxapi.com', '/2/files/upload'),
            bodyFile: file, write: true).timeout(const Duration(seconds: 2)),
            failure(mode == 'paused cancellation' ? 'cancelled' : 'uncertain'));
        await entered.future.timeout(const Duration(seconds: 2));
        if (mode == 'paused cancellation') wire.close();
        await result;
      } finally {
        wire.close();
        await reader?.cancel();
        await file.dispose();
        expect(fixture.files, isEmpty);
      }
    });
  }
  test('ciphertext allocation never asks ordinary status and bounded writes carry the ticket', () async {
    final fixture = CipherFixture(), calls = <Map<String, dynamic>>[];
    Future<Map<String, dynamic>> agent(Map<String, dynamic> request) async {
      calls.add(request);
      if (request['type'] == 'status') throw StateError('ordinary status would expire a read-only session');
      return fixture.agent(request);
    }
    final file = await SyncCiphertext.create(agent: agent);
    try {
      final data = <int>[79, 86, 66, 49, ...List.filled(65536, 0)];
      final result = await SyncCiphertext.consume(Stream.value(data), outputFile: file);
      expect(result.bytes, data.length);
      final writes = calls.where((r) => r['type'] == 'sync_ciphertext_write').toList();
      expect(writes, hasLength(2));
      expect(writes.map((r) => r['offset']).toList(), [0, 65536]);
      for (final request in writes) {
        expect(request['file'], file.ticket);
        expect(base64Decode(request['bytes'] as String).length, lessThanOrEqualTo(65536));
        expect(request.containsKey('path'), false);
      }
    } finally { await file.dispose(); }
  });
  test('ciphertext propagates native rejection without touching a replaced download path', () async {
    final fixture = CipherFixture();
    Future<Map<String, dynamic>> agent(Map<String, dynamic> request) async {
      if (request['type'] == 'sync_ciphertext_write') throw AgentException('vault', 'sync.cloud.staging');
      return fixture.agent(request);
    }
    final file = await SyncCiphertext.create(agent: agent);
    final external = await File('${fixture.root!.path}/outside').writeAsBytes([1, 2, 3]);
    final original = fixture.files[file.ticket['id']]!;
    await original.delete(); await Link(file.path).create(external.path);
    try {
      await expectLater(SyncCiphertext.consume(Stream.value([79, 86, 66, 49]), outputFile: file),
          throwsA(isA<AgentException>()));
      expect(await external.readAsBytes(), [1, 2, 3]);
    } finally { await Link(file.path).delete(); fixture.files.remove(file.ticket['id']); await file.dispose(); }
    // The platform test proves no Dart open occurs; real no-follow/inode rejection is covered in Rust.
  });
  test('ciphertext consumes a split OVB prefix and verifies count and digest', () async {
    final fixture = CipherFixture();
    final file = await SyncCiphertext.create(agent: fixture.agent);
    try {
      final result = await SyncCiphertext.consume(Stream.fromIterable([[79], [86, 66], [49, 0, 255]]),
          outputFile: file, limit: 6);
      expect(result.bytes, 6);
      expect(result.sha256, cloudDigest([79, 86, 66, 49, 0, 255]));
      final inspected = await SyncCiphertext.inspect(file.ticket, agent: fixture.agent);
      expect(inspected.bytes, result.bytes);expect(inspected.sha256Hex, result.sha256);
      expect(await inspected.openRead().expand((chunk) => chunk).toList(), [79, 86, 66, 49, 0, 255]);
    } finally { await file.dispose(); }
    expect(fixture.files, isEmpty);
  });
  for (final entry in <String, List<List<int>>>{
    'empty': [], 'short magic': [[79, 86, 66]],
    'wrong magic': [[79, 86, 66, 50]], 'over limit': [[79, 86, 66, 49, 0]],
  }.entries) {
    test('ciphertext rejects ${entry.key} and releases its ticket', () async {
      final fixture = CipherFixture();
      final file = await SyncCiphertext.create(agent: fixture.agent);
      try {
        await expectLater(SyncCiphertext.consume(Stream.fromIterable(entry.value), outputFile: file, limit: 4),
            throwsA(isA<AgentException>().having((e) => e.message, 'message',
                entry.key == 'over limit' ? 'sync.errors.responseTooLarge' : 'sync.errors.integrity')));
      } finally { await file.dispose(); }
      expect(fixture.files, isEmpty);
    });
  }
  test('ciphertext closes after a broken stream and permits ticket cleanup', () async {
    final fixture = CipherFixture();
    final file = await SyncCiphertext.create(agent: fixture.agent);
    try {
      Stream<List<int>> broken() async* { yield [79, 86, 66, 49]; throw StateError('test stream failure'); }
      await expectLater(SyncCiphertext.consume(broken(), outputFile: file), throwsStateError);
    } finally { await file.dispose(); }
    expect(fixture.files, isEmpty);
  });
  test('ciphertext forwards generation rejection and release tolerates an already released ticket', () async {
    final fixture = CipherFixture();var releases = 0;
    Future<Map<String, dynamic>> agent(Map<String, dynamic> q) async {
      if (q['type'] == 'sync_ciphertext_end') releases++;
      if (q['type'] == 'sync_ciphertext_inspect' && (q['file'] as Map)['generation'] != 1) {
        throw AgentException('locked', 'sync.errors.locked');
      }
      return fixture.agent(q);
    }
    final file = await SyncCiphertext.create(agent: agent);
    try {
      expect(() => file.ticket['generation'] = 2, throwsUnsupportedError);
      await expectLater(SyncCiphertext.inspect({...file.ticket, 'generation': 2}, agent: agent),
          throwsA(isA<AgentException>().having((e) => e.code, 'code', 'locked')));
    } finally { await file.dispose();await file.dispose(); }
    expect(releases, 2);expect(fixture.files, isEmpty);
  });
  test('ciphertext propagates transport cancellation without returning a successful digest', () async {
    final fixture = CipherFixture();
    final file = await SyncCiphertext.create(agent: fixture.agent);
    Stream<List<int>> cancelled() async* {
      yield [79, 86, 66, 49];throw AgentException('locked', 'sync.errors.locked');
    }
    try {
      await expectLater(SyncCiphertext.consume(cancelled(), outputFile: file),
          throwsA(isA<AgentException>().having((e) => e.code, 'code', 'locked')));
    } finally { await file.dispose(); }
    expect(fixture.files, isEmpty);
  });
  testWidgets('unsigned macOS stops before Dropbox login or remote restore', (t) async {
    if(!Platform.isMacOS)return;
    final calls=<String>[],messenger=TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(cloudPlatform,(c)async{calls.add(c.method);if(c.method=='cloudCredentialSigningReady')return false;throw StateError('unexpected credential or remote operation');});
    addTearDown(()=>messenger.setMockMethodCallHandler(cloudPlatform,null));
    await t.pumpWidget(MaterialApp(home:Builder(builder:(ctx)=>TextButton(onPressed:()=>revisionConfiguration(ctx,RemoteChannel.dropbox,{},bootstrap:true),child:const Text('begin')))));
    await t.tap(find.text('begin'));await t.pumpAndSettle();
    expect(find.byType(AlertDialog),findsOneWidget);expect(find.byType(TextField),findsNothing);expect(calls,['cloudCredentialSigningReady']);
    await t.tap(find.byType(TextButton).last);await t.pumpAndSettle();
  });
  testWidgets(
      'unsigned macOS reports missing CloudKit container without opening iCloud or writing a binding',
      (t) async {
    if (!Platform.isMacOS) return;
    final methods = <String>[];
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(cloudPlatform, (c) async {
      methods.add(c.method);
      if (c.method == 'cloudKitContainers') return <String>[];
      if (c.method == 'agentRequest' &&
          jsonDecode(c.arguments as String)['type'] == 'status')
        return jsonEncode({
          'type': 'ok',
          'payload': {
            'vault_exists': false,
            'unlocked': false,
            'vault_lock_generation': 1
          }
        });
      throw StateError('unexpected method');
    });
    addTearDown(() => messenger.setMockMethodCallHandler(cloudPlatform, null));
    await t.pumpWidget(MaterialApp(
        home: Builder(
            builder: (c) => TextButton(
                onPressed: () => revisionConfiguration(
                    c, RemoteChannel.cloudkit, {},
                    bootstrap: true),
                child: const Text('fixture open')))));
    await t.tap(find.text('fixture open'));
    await t.pumpAndSettle();
    await t.tap(find.text('验证账户并继续'));
    await t.pumpAndSettle();
    expect(find.text(cloudReason('capability')), findsOneWidget);
    expect(methods, ['agentRequest', 'cloudKitContainers']);
    await t.tap(find.text('common.cancel'));
    await t.pumpAndSettle();
  });
  for (final c in [RemoteChannel.dropbox, RemoteChannel.onedrive]) {
    test(
        'system-browser PKCE callback, exact source, state, S256 and no client secret: ' +
            c.name, () async {
      final oauth = PublicClient(
          c,
          c == RemoteChannel.dropbox
              ? 'fixtureApp'
              : '00112233-4455-6677-8899-aabbccddeeff');
      String? challenge;
      String field(http.Request r, String k) =>
          Uri.splitQueryString(r.body)[k]!;
      final w = CloudWire(MockClient((r) async {
        expect(r.method, 'POST');
        expect(r.followRedirects, false);
        expect(
            r.url.host,
            c == RemoteChannel.dropbox
                ? 'api.dropboxapi.com'
                : 'login.microsoftonline.com');
        expect(r.body, isNot(contains('client_secret')));
        expect(field(r, 'redirect_uri'), oauth.redirect.toString());
        expect(
            oauth
                .authorization('fixture', field(r, 'code_verifier'))
                .queryParameters['code_challenge'],
            challenge);
        return js({
          'token_type': 'Bearer',
          'access_token': 'test-access',
          'refresh_token': 'test-refresh'
        });
      }));
      addTearDown(w.close);
      final token = await oauth.authorize(w, (auth) async {
        expect(auth.queryParameters['code_challenge_method'], 'S256');
        challenge = auth.queryParameters['code_challenge'];
        final st = auth.queryParameters['state']!;
        expect(
            oauth.callbackCode(
                Uri.parse(oauth.callback + '?state=' + st + '&code=a'),
                'GET',
                'localhost:9999',
                st),
            null);
        for (final state in ['invalid', st]) {
          final socket =
              await Socket.connect(InternetAddress.loopbackIPv4, oauth.port);
          try {
            socket.write('GET ' +
                oauth.callback +
                '?state=' +
                state +
                '&code=test-code HTTP/1.1\r\nHost: 127.0.0.1:' +
                oauth.port.toString() +
                '\r\nConnection: close\r\n\r\n');
            await socket.flush();
            final response = await utf8.decoder.bind(socket).join();
            expect(response,
                startsWith(state == st ? 'HTTP/1.1 200' : 'HTTP/1.1 400'));
          } finally {
            socket.destroy();
          }
        }
        return true;
      });
      expect(token.refresh, 'test-refresh');
      expect(token.toString(), isNot(contains('test-refresh')));
    });
  }
  for (final channel in ['dropbox', 'cloudkit']) {
    test(
        '$channel conditional publication, byte-exact append-only archive, stale preview and read-only recovery',
        () async {
      final DropFixture? db = channel == 'dropbox' ? DropFixture() : null;
      final ck = CkFixture();
      final raw = db?.store() ?? ck.create();
      final v = RevisionVault(raw, agent: ck.tickets.agent),
          a = bytes('OVB1syntheticA'),
          b = bytes('OVB1syntheticB');
      final h1 = head('a', a), h2 = head('b', b, 'a');
      expect((await v.pair('loc'))['empty'], true);
      final first =
          await v.publish({'head': h1, 'ovb': base64Encode(a)}, 'loc', ok);
      final tag = first['etag'] as String;
      await v.archive(h1, boundRevision(tag), ok);
      await v.archive(h1, boundRevision(tag), ok);
      expect(
          (await raw.get('history/protected/v1/${h1['mac']}/snapshot.ovb',
                  maxCloudBlob))!
              .bytes,
          a);
      final published = await v.publish({
        'head': h2,
        'expected_head': h1,
        'etag': tag,
        'ovb': base64Encode(b)
      }, 'loc', ok);
      await expectLater(
          v.publish({
            'head': h2,
            'expected_head': h1,
            'etag': tag,
            'ovb': base64Encode(b)
          }, 'loc', ok),
          failure('conflict'));
      final count =
          db?.writes ?? ck.calls.where((s) => s == 'cloudKitPut').length;
      final pair = await v.pair('loc');
      expect(pair.containsKey('remote_ovb'), false);
      expect(await ck.tickets.files[(pair['remote_file'] as Map)['id']]!.readAsBytes(), b);
      await SyncCiphertext.release(pair['remote_file'], agent: ck.tickets.agent);
      expect(
          (await v.publish({'head': h2, 'expected_head': h1, 'resume': true},
              'loc', ok))['etag'],
          published['etag']);
      expect(db?.writes ?? ck.calls.where((s) => s == 'cloudKitPut').length,
          count);
    });
  }
  test(
      'Dropbox missing and denied are distinct; ambiguous snapshot PUT never publishes head',
      () async {
    final f = DropFixture(), d = f.store();
    expect(await d.owner(), 'dbid:synthetic-owner');
    f.denied = true;
    await expectLater(d.get('head.json', maxCloudHead), failure('denied'));
    f.denied = false;
    f.drop = true;
    final b = bytes('OVB1x');
    await expectLater(
        RevisionVault(d)
            .publish({'head': head('a', b), 'ovb': base64Encode(b)}, 'loc', ok),
        failure('uncertain'));
    expect(f.writes, 1);
    expect(await d.get('head.json', maxCloudHead), null);
  });
  test(
      'Dropbox fresh restore reads only with volatile grant; binding and OS secret only after confirmed exact vault',
      () async {
    final f = DropFixture(),
        s = f.store(),
        h = head('a', bytes('OVB1encrypted'));
    await RevisionVault(s).publish(
        {'head': h, 'ovb': base64Encode(bytes('OVB1encrypted'))},
        'fixture',
        ok);
    Map<String, dynamic> status = {
      'vault_exists': false,
      'unlocked': false,
      'vault_lock_generation': 3
    };
    Map? saved;
    final tickets = CipherFixture();
    final sec = <String>[], events = <String>[];
    final v = RevisionCloud((q) async {
      events.add(q['type'] as String);
      if ((q['type'] as String).startsWith('sync_ciphertext_')) return tickets.agent(q);
      switch (q['type']) {
        case 'status':
          return status;
        case 'app_settings_get':
          return {
            'settings': {if (saved != null) revisionProvider: saved}
          };
        case 'sync_revision_cloud_configure':
          saved = q['settings'] as Map;
          return {'saved': true};
        default:
          throw StateError('unexpected');
      }
    }, (op, a) async {
      sec.add(op);
      return null;
    }, transport: () => CloudWire(MockClient(f.run)));
    final draft = {
      ...RevisionCloud.metadata(
          {'channel': 'dropbox', 'app': 'fixtureApp', 'owner': f.account}),
      'cloud_session': CloudTokens('fixture-access', 'fixture-refresh')
    };
    final n = f.writes;
    final read = await v.invoke('webdavBootstrapRead', {}, draft);
    expect(read['head'], h);
    expect(sec, isEmpty);
    expect(saved, null);
    expect(f.writes, n);
    status = {
      'vault_exists': true,
      'unlocked': true,
      'vault_id': '1',
      'vault_lock_generation': 4
    };
    await expectLater(v.invoke('webdavBootstrapRead', {}, draft),
        throwsA(isA<PlatformException>()));
    await expectLater(
        v.invoke('s3BootstrapSave', {}, {
          ...draft,
          'restored_head': h,
          'restored_etag': 'wrong',
          'restored_generation': 4
        }),
        throwsA(isA<PlatformException>()));
    expect(sec, isEmpty);
    await v.invoke('s3BootstrapSave', {}, {
      ...draft,
      'restored_head': h,
      'restored_etag': read['etag'],
      'restored_generation': 4
    });
    expect(sec, ['cloudStoreCredential']);
    expect(jsonEncode(saved), isNot(contains('fixture-refresh')));
    expect(f.writes, n);
  });
  test('Dropbox and CloudKit no-upload preview calls only trusted native current proof, never archive or ACK',()async{
    for(final c in ['dropbox',if(Platform.isMacOS)'cloudkit']){
      final f=DropFixture(),owner=c=='dropbox'?f.account:'fixtureowner',m=RevisionCloud.metadata({'channel':c,'owner':owner,'app':c=='dropbox'?'fixtureApp':'iCloud.fixture'});
      final h=head('a',bytes('OVB1synthetic')),calls=<String>[],slot=<String>[];
      final v=RevisionCloud((r) async{
        calls.add(r['type'] as String);
        switch(r['type']){
          case 'status':return {'unlocked':true,'vault_exists':true,'vault_id':'fixture-v','vault_lock_generation':10};
          case 'app_settings_get':return {'settings':{revisionProvider:m}};
          case 'sync_s3_history_intent':return {'required':true,'purpose':'current','head':h,'etag':'"v1"'};
          case 'sync_s3_verify':final p=r['proof'] as Map;expect(p['purpose'],'current');expect(p['reference'],'fixture-plan');expect(p['provider'],c);return {'verified':true};
          default:throw StateError('unexpected local mutation');
        }
      },(op,a)async{slot.add(op);if(op=='cloudKitIdentity')return owner;throw StateError('unexpected secret or asset mutation');},transport:()=>CloudWire(MockClient(f.run)));
      await v.invoke('s3ProtectPrevious',m,{'plan_id':'fixture-plan',if(c=='dropbox')'cloud_session':CloudTokens('fixture-access','fixture-refresh')});
      expect(f.writes,0);expect(calls.where((s)=>s=='sync_s3_verify').length,1);expect(slot.every((op)=>op=='cloudKitIdentity'),true);
    }
  });
  test('Graph download explicitly requests its short-lived link and never trusts a stale item',() async {
    final f=GraphFixture(), s=f.create();await s.connect();
    final item=await s.upload(bytes('OVB1fixture'),ok);
    final data=await s.download(item);expect(data,bytes('OVB1fixture'));
    final before=f.requests.where((r)=>r.url==f.download).length;
    f.noLink=true;await expectLater(s.download(item),failure('downloadLink'));expect(f.requests.where((r)=>r.url==f.download).length,before);
    f.noLink=false;f.expired=true;await expectLater(s.download(item),failure('downloadLink'));
    f.expired=false;f.changedOnDownload=true;await expectLater(s.download(item),failure('conflict'));
  });
  test('Dropbox has no credential access on refused detach and never undoes a successful detach',() async {
    final m=RevisionCloud.metadata({'channel':'dropbox','app':'fixtureApp','owner':'dbid:fixture'});
    Map? current=m;bool pending=true,failDelete=true;final ops=<String>[];
    final v=RevisionCloud((req) async {
      if(req['type']=='status')return {'unlocked':true,'vault_exists':true,'vault_id':'fixture-v','vault_lock_generation':7};
      if(req['type']=='app_settings_get')return {'settings':{if(current!=null) revisionProvider:current}};
      expect(req['type'],'sync_revision_cloud_configure');expect(req['disconnect_location'],m['location']);
      expect(req['disconnect_session'],{'vault_id':'fixture-v','generation':7});
      if(pending)throw PlatformException(code:'sync.s3.confirmPending');current=null;return {'saved':true};
    },(op,args)async{
      ops.add(op);expect(op,'cloudForgetCredential');expect(current,isNull);expect(args['only_if_unbound'],true);
      expect(args['expected_vault_id'],'fixture-v');expect(args['expected_generation'],7);
      if(failDelete)throw PlatformException(code:'locked');return null;
    },transport:()=>CloudWire(MockClient((_)async=>throw StateError('no remote call on detach'))));
    await expectLater(v.invoke('webdavRemove',m),throwsA(isA<PlatformException>()));expect(ops,isEmpty);expect(current,m);
    pending=false;expect((await v.invoke('webdavRemove',m))['credential_cleanup_pending'],true);expect(ops,['cloudForgetCredential']);expect(current,isNull);
    current=m;failDelete=false;expect(await v.invoke('webdavRemove',m),isEmpty);expect(ops.length,2);
  });
  test(
      'OneDrive Personal multi-part create-only, verified download and duplicate performs no write',
      () async {
    final f = GraphFixture(), d = f.create();
    await d.connect();
    final data = Uint8List(16 * 320 * 1024 + 17)
      ..setAll(0, ascii.encode('OVB1'));
    final file = await d.upload(data, ok);
    expect(f.sessions, 1);
    expect(f.requests.where((r) => r.method == 'PUT'), hasLength(2));
    expect((await d.list()).single.id, file.id);
    expect((await d.download(file)).length, data.length);
    await d.upload(data, ok);
    expect(f.sessions, 1);
  });
  test(
      'OneDrive final conflict/lost reply never replaces, lost success recovered solely by reading',
      () async {
    final f = GraphFixture(), d = f.create(), b = bytes('OVB1synthetic');
    await d.connect();
    f.finalConflict = true;
    await expectLater(d.upload(b, ok), failure('conflict'));
    expect(f.sessions, 1);
    expect(f.data, null);
    f.finalConflict = false;
    f.lost = true;
    await expectLater(d.upload(b, ok), failure('uncertain'));
    expect(f.sessions, 2);
    final saved = (await d.list()).single;
    expect(await d.download(saved), b);
    expect(f.sessions, 2);
    f.tamper = true;
    await expectLater(d.download(saved), failure('integrity'));
  });
  test(
      'OneDrive rejects permission errors, changed file tags, unsupported transfer origins, no bearer on transfer host',
      () async {
    final f = GraphFixture(), d = f.create();
    await d.connect();
    f.permission = true;
    await expectLater(d.list(), failure('denied'));
    f.permission = false;
    final item = await d.upload(bytes('OVB1synthetic'), ok);
    f.tag = '"new"';
    await expectLater(d.download(item), failure('conflict'));
    expect(
        () => OneDriveBackups.transferUri('https://unexpected.invalid/a',
            upload: false),
        failure('integrity'));
  });
  test(
      'changing session while delayed transport is open cancels instead of publishing stale success',
      () async {
    final first = Completer<void>(), release = Completer<void>();
    final w = CloudWire(MockClient((_) async {
      first.complete();
      await release.future;
      return js({});
    }));
    final go = w.req('GET', Uri.https('unit.invalid', '/test'));
    await first.future;
    w.close();
    await expectLater(go, failure('cancelled'));
    release.complete();
  });
}
