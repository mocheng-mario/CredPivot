import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:aws_common/aws_common.dart' show AWSHttpMethod;
import 'package:credpivot_aws_s3/src/sign_s3_headers.dart';
import 'package:crypto/crypto.dart';

import 'package:credpivot_aws_s3/credpivot_aws_s3.dart';
import 'package:credpivot_macos/agent_bridge.dart';
import 'package:credpivot_macos/aws_s3_sync.dart';
import 'package:credpivot_macos/sync_scopes.dart';
import 'package:credpivot_macos/webdav_sync.dart';
import 'package:credpivot_macos/webdav_bootstrap.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

final target = AwsS3Target(
    region: 'ap-northeast-1', bucket: 'sample.unit', prefix: 'test/vault');
final config = <String, dynamic>{
  'channel': 'aws',
  'region': target.region,
  'bucket': target.bucket,
  'prefix': target.prefix,
  'location': target.location
};
final draft = S3DraftCredentials(
    'FIXTURE_ONLY_ID', 'fixture-only-secret', 'fixture-only-token');
const digest =
    '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';
final head = <String, dynamic>{
  'format': 'credpivot-sync',
  'revision': 'A',
  'parent': null,
  'vault_id': '00112233-4455-6677-8899-001122334455',
  'snapshot': 'snapshots/credpivot_A.ovb',
  'sha256': digest,
  'mac': 'ab' * 32
};
Matcher matcherFor(String key) =>
    throwsA(isA<PlatformException>().having((e) => e.code, 'code', key));

class TrackedUploadFile extends Fake implements File {
  TrackedUploadFile(this.payload, {this.failUploadRead = false});
  final List<int> payload;
  final bool failUploadRead;
  int opened = 0, released = 0;
  @override
  Future<int> length() async => payload.length;
  @override
  Stream<List<int>> openRead([int? start, int? end]) {
    late StreamController<List<int>> controller;
    controller = StreamController<List<int>>(
      onListen: () {
        opened++;
        final data = payload.sublist(start ?? 0, end ?? payload.length);
        final middle = data.length ~/ 2;
        controller.add(data.sublist(0, middle));
        if (failUploadRead) {
          controller.addError(const FileSystemException('synthetic read failure'));
        } else {
          controller.add(data.sublist(middle));
        }
        unawaited(controller.close());
      },
      onCancel: () { released++; },
    );
    return controller.stream;
  }
}

class Fixture {
  Directory? scratch;
  int ticketSerial = 0;
  final files = <String, File>{};
  Map<String, dynamic>? active;
  final records = <String, String>{},
      objects = <String, List<int>>{},
      etag = <String, String>{};
  final agentLog = <Map<String, dynamic>>[];
  final wire = <String>[];
  bool exists = false, unlocked = false;
  int gen = 7;
  final deviceOps = <String>[];
  Map<String, dynamic> get status => {
        'vault_exists': exists,
        'unlocked': unlocked,
        'vault_lock_generation': gen,
        if (exists) 'vault_id': head['vault_id']
      };
  void seedBackup() {
    objects['head.json'] = utf8.encode(jsonEncode(head));
    objects['snapshots/credpivot_A.ovb'] = utf8.encode('hello');
    etag['head.json'] = '"head-1"';
    etag['snapshots/credpivot_A.ovb'] = '"blob-1"';
  }

  bool currentOnly=false, proofFails=false;
  bool pending = false, failCleanup = false, failConfigure = false,
      protect = false,
      denyAccess = false,
      dropReply = false;
  Completer<void>? pauseRead, entered;
  int writes = 0;
  late final sync = AwsS3Sync(
      agent: agent,
      device: device,
      factory: (target, credentials) => AwsS3VaultStore(
          target: target,
          credentials: credentials,
          client: MockClient(httpRequest)));
  Future<Map<String, dynamic>> agent(Map<String, dynamic> req) async {
    agentLog.add(req);
    switch (req['type']) {
      case 'status':
        return status;
      case 'sync_ciphertext_begin':
        if (scratch == null) {
          scratch = await Directory.systemTemp.createTemp('credpivot-s3-ticket-test-');
          addTearDown(() async { await scratch!.delete(recursive: true); });
        }
        final id = 'fixture-${++ticketSerial}';
        final file = await File('${scratch!.path}/$id.ovb').create();
        files[id] = file;
        return {'file': {'id': id, 'generation': gen}, 'path': file.path, 'bytes': 0};
      case 'sync_ciphertext_write':
        final file = files[(req['file'] as Map)['id']]!, output = await file.open(mode: FileMode.append);
        try { expect(await output.length(), req['offset']); await output.writeFrom(base64Decode(req['bytes'] as String)); }
        finally { await output.close(); }
        return {'written': true};
      case 'sync_ciphertext_read':
        final data = await files[(req['file'] as Map)['id']]!.readAsBytes();
        final offset = req['offset'] as int, length = req['length'] as int;
        expect(data.length, req['expected_bytes']); expect(length, lessThanOrEqualTo(64 * 1024));
        return {'bytes': base64Encode(data.sublist(offset, offset + length))};
      case 'sync_ciphertext_inspect':
        final file = files[(req['file'] as Map)['id']]!;
        final data = await file.readAsBytes();
        return {'file': req['file'], 'path': file.path, 'bytes': data.length,
          'sha256': sha256.convert(data).toString()};
      case 'sync_ciphertext_end':
        final file = files.remove((req['file'] as Map)['id']);
        if (file != null) await file.delete();
        return {'released': file != null};
      case 'app_settings_get':
        return {
          'settings': {if (active != null) awsS3Provider: active}
        };
      case 'sync_aws_s3_configure':
        if (req['settings']==null) {
          expect(req['disconnect_location'],target.location);
          expect(req['disconnect_session'],{'vault_id':head['vault_id'],'generation':gen});
          if(pending) throw PlatformException(code:'sync.s3.confirmPending');
        }
        if (failConfigure) throw PlatformException(code: 'settings-failed');
        active = req['settings'] as Map<String, dynamic>?;
        return {'saved': true};
      case 'sync_s3_history_intent':
        return {'required': protect || currentOnly, if(currentOnly)'purpose':'current', 'head': head, 'etag': etag['head.json']};
      case 'sync_s3_verify':
        final proof = req['proof'] as Map;
        for (final key in [
          'live',
          'snapshot',
          if (proof['purpose'] == 'archive') 'archived'
        ]) {
          final q = Uri.splitQueryString(proof[key] as String);
          expect(q['X-Amz-Expires'], '90');
          expect(q['X-Amz-SignedHeaders'], 'host');
          expect(q['X-Amz-Credential'],
              contains('/ap-northeast-1/s3/aws4_request'));
        }
        if(proofFails)throw PlatformException(code:'sync.s3.changed');
        if (proof['purpose'] == 'archive') {
          final prefix = 'history/protected/v1/${head['mac']}';
          if (objects['$prefix/head.json'] == null ||
              utf8.decode(objects['$prefix/snapshot.ovb'] ?? []) != 'hello')
            throw PlatformException(code: 'sync.errors.integrity');
        }
        return {'verified': true};
      case 'sync_publish_authorize':
        return {'authorized': true, 'preserve_previous': protect};
      default:
        throw StateError('Unexpected agent operation');
    }
  }

  Future<String?> device(String op, Map<String, dynamic> args) async {
    expect(args['location'], target.location);
    deviceOps.add(op);
    if (args.containsKey('expected_vault_id')) {
      expect(args['expected_vault_id'], head['vault_id']);
      expect(args['expected_generation'], gen);
    }
    switch (op) {
      case 's3ReadCredentials':
        return records[target.location];
      case 's3StoreCredentials':
        records[target.location] = args['record'] as String;
        return null;
      case 's3ForgetCredentials':
        if(args['only_if_unbound']==true) {
          expect(active,isNull);
          if(failCleanup)throw PlatformException(code:'locked');
        }
        records.remove(target.location);
        return null;
      default:
        throw StateError('Unexpected secure-store operation');
    }
  }

  Future<http.Response> httpRequest(http.Request r) async {
    final path = r.url.pathSegments.skip(3).join('/');
    expect(r.url.host, 's3.ap-northeast-1.amazonaws.com');
    wire.add('${r.method} $path');
    if (denyAccess) return http.Response('', 403);
    if (r.method == 'GET') {
      if (pauseRead != null) {
        entered!.complete();
        await pauseRead!.future;
        pauseRead = null;
      }
      return objects.containsKey(path)
          ? http.Response.bytes(objects[path]!, 200,
              headers: {'etag': etag[path]!})
          : http.Response('<Error><Code>NoSuchKey</Code></Error>', 404);
    }
    expect(r.method, 'PUT');
    if (r.headers['if-none-match'] == '*' && objects.containsKey(path) ||
        r.headers['if-match'] != null && r.headers['if-match'] != etag[path]) {
      return http.Response('', 412);
    }
    objects[path] = r.bodyBytes;
    etag[path] = '"tag-${++writes}"';
    if (dropReply && path == 'head.json') {
      dropReply = false;
      throw const FormatException('synthetic interrupted response');
    }
    return http.Response('', 200);
  }

  Future<Map<String, dynamic>> save([S3DraftCredentials? credentials]) =>
      sync.invoke('webdavSave', {}, {
        'provider': awsS3Provider,
        ...config,
        's3_credentials': credentials ?? draft
      });
  Map<String, dynamic> get publish => {
        'location': target.location,
        'head': head,
        'expected_head': null,
        'etag': null,
        'ovb': 'aGVsbG8='
      };
}

S3SnapshotSource uploadSource(File file, List<int> payload) => S3SnapshotSource(
    bytes: payload.length, sha256Hex: sha256.convert(payload).toString(), openRead: file.openRead);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test('S3 upload rejects bytes different from verified source before publishing Head', () async {
    final fixture=Fixture(), payload=utf8.encode('OVB1 verified snapshot'), changed=List<int>.from(payload)..[0]^=1;
    final store=AwsS3VaultStore(target:target,credentials:()async=>const AWSCredentials('SYNTHETICACCESS','fixture-secret'),client:MockClient(fixture.httpRequest));
    try {
      final prepared=Uint8List.fromList(utf8.encode(jsonEncode({...head,'sha256':sha256.convert(payload).toString()})));
      await expectLater(store.publishPrepared(expected:await store.readHead(),preparedHead:prepared,
        snapshotFile:S3SnapshotSource(bytes:payload.length,sha256Hex:sha256.convert(payload).toString(),openRead:()=>Stream.value(changed)),
        authorize:(_,__)async{}),throwsA(isA<S3SyncException>().having((e)=>e.code,'code',S3Failure.invalidObject)));
      expect(fixture.objects.containsKey('head.json'),false);
    } finally { store.close(); }
  });
  test('S3 successful corrupt snapshot PUT is read back before Head publication', () async {
    final fixture=Fixture(), payload=utf8.encode('OVB1 verified S3 snapshot');
    final store=AwsS3VaultStore(target:target,credentials:()async=>const AWSCredentials('SYNTHETICACCESS','fixture-secret'),
      client:MockClient((request)async{
        final reply=await fixture.httpRequest(request);
        if(request.method=='PUT' && request.url.path.endsWith('.ovb') && reply.statusCode==200){
          final key=fixture.objects.keys.singleWhere((key)=>key.endsWith('.ovb'));
          final changed=List<int>.from(fixture.objects[key]!);changed[0]^=1;fixture.objects[key]=changed;
        }
        return reply;
      }));
    try {
      final prepared=Uint8List.fromList(utf8.encode(jsonEncode({...head,'sha256':sha256.convert(payload).toString()})));
      await expectLater(store.publishPrepared(expected:await store.readHead(),preparedHead:prepared,
        encryptedSnapshot:Uint8List.fromList(payload),authorize:(_,__)async{}),
        throwsA(isA<S3SyncException>().having((e)=>e.code,'code',S3Failure.invalidObject)));
      expect(fixture.objects.containsKey('head.json'),false);
    } finally { store.close(); }
  });
  test('S3 corrupted protected snapshot cannot publish its history Head', () async {
    final fixture=Fixture()..seedBackup();
    final store=AwsS3VaultStore(target:target,credentials:()async=>const AWSCredentials('SYNTHETICACCESS','fixture-secret'),
      client:MockClient((request)async{
        final reply=await fixture.httpRequest(request);
        if(request.method=='PUT' && request.url.path.endsWith('/snapshot.ovb') && reply.statusCode==200){
          final key=fixture.objects.keys.singleWhere((key)=>key.startsWith('history/') && key.endsWith('.ovb'));
          final changed=List<int>.from(fixture.objects[key]!);changed[0]^=1;fixture.objects[key]=changed;
        }
        return reply;
      }));
    try {
      final old=await store.readHead();
      await expectLater(store.protectPrevious(old,()async{}),
        throwsA(isA<S3SyncException>().having((e)=>e.code,'code',S3Failure.invalidObject)));
      expect(fixture.objects['head.json'],utf8.encode(jsonEncode(head)));
      expect(fixture.objects.keys.where((key)=>key.startsWith('history/') && key.endsWith('/head.json')),isEmpty);
    } finally { store.close(); }
  });
  for (final mode in ['unread failure', 'midstream failure', 'body read failure', 'paused cancellation', 'paused timeout']) {
    test('file upload releases its reader after $mode without publishing head', () async {
      // 普通 MockClient 会先读完整个 body；这里特意不消费或停在第一块，验证失败出口。
      final f = Fixture(), payload = utf8.encode('OVB1 synthetic streaming failure');
      final source = TrackedUploadFile(payload, failUploadRead: mode == 'body read failure');
      final entered = Completer<void>();
      StreamIterator<List<int>>? reader;
      Stream<List<int>>? abandonedBody;
      final store = AwsS3VaultStore(target: target,
          timeout: Duration(seconds: mode == 'paused timeout' ? 1 : 30),
          credentials: () async => const AWSCredentials('SYNTHETICACCESS', 'fixture-secret'),
          client: MockClient.streaming((request, body) async {
            if (request.method == 'PUT' && request.url.path.endsWith('.ovb')) {
              if (mode != 'unread failure') {
                reader = StreamIterator(body);
                expect(await reader!.moveNext(), isTrue);
              } else {
                abandonedBody = body;
              }
              entered.complete();
              if (mode == 'body read failure') await reader!.moveNext();
              if (mode == 'paused cancellation' || mode == 'paused timeout') {
                await (request as http.Abortable).abortTrigger;
                throw http.RequestAbortedException(request.url);
              }
              throw http.ClientException('synthetic connection failure');
            }
            final response = await f.httpRequest(http.Request(request.method, request.url)
              ..headers.addAll(request.headers)
              ..bodyBytes = await body.toBytes());
            return http.StreamedResponse(Stream.value(response.bodyBytes), response.statusCode,
                headers: response.headers, contentLength: response.bodyBytes.length);
          }));
      try {
        final expected = await store.readHead();
        final prepared = Uint8List.fromList(utf8.encode(jsonEncode({...head, 'sha256': sha256.convert(payload).toString()})));
        final result = expectLater(store.publishPrepared(expected: expected, preparedHead: prepared,
            snapshotFile: uploadSource(source, payload), authorize: (_, __) async {}).timeout(const Duration(seconds: 2)),
            throwsA(isA<S3SyncException>().having((e) => e.code, 'code',
                mode == 'paused cancellation' ? S3Failure.cancelled : S3Failure.writeUnconfirmed)));
        await entered.future.timeout(const Duration(seconds: 2));
        if (mode == 'paused cancellation') store.cancel();
        await result;
        expect(source.opened, mode == 'unread failure' ? 0 : 1,
            reason: 'Signing uses verified metadata; upload opens only after body subscription.');
        expect(source.released, source.opened, reason: 'No reader may survive the request.');
        if (abandonedBody != null) {
          await expectLater(abandonedBody!.drain<void>(), throwsA(isA<http.RequestAbortedException>()));
          expect(source.opened, 0, reason: 'A late consumer cannot reopen a retired request.');
        }
        expect(f.objects.containsKey('head.json'), isFalse);
      } finally {
        store.close();
        await reader?.cancel();
      }
    });
  }
  test('file payload headers equal the SDK byte signer for AWS and R2', () async {
    final payload = utf8.encode('OVB1 synthetic file payload');
    const key = AWSCredentials('SYNTHETICACCESS', 'fixture-secret', 'fixture-token');
    for (final region in ['ap-northeast-1', 'auto']) {
      final uri = Uri.https(region == 'auto' ? '${'01' * 16}.r2.cloudflarestorage.com'
          : 's3.ap-northeast-1.amazonaws.com', '/sample-unit/test/snapshots/credpivot_test.ovb');
      Future<Map<String, String>> sign(bool file) => signS3Headers(credentials: key,
          region: region, now: DateTime.utc(2026, 11, 1), method: AWSHttpMethod.put, uri: uri,
          headers: const {'if-none-match': '*', 'content-type': 'application/octet-stream'},
          body: file ? const [] : payload,
          payloadHash: file ? sha256.convert(payload).toString() : null,
          contentLength: file ? payload.length : null);
      expect(await sign(true), await sign(false));
    }
  });
  test('file upload download and protected history keep bytes and digest checks', () async {
    final dir = await Directory.systemTemp.createTemp('credpivot-s3-file-test-');
    final f = Fixture(), payload = utf8.encode('OVB1 synthetic file snapshot');
    final store = AwsS3VaultStore(target: target,
        credentials: () async => const AWSCredentials('SYNTHETICACCESS', 'fixture-secret'),
        client: MockClient((r) async {
          if (r.method == 'PUT') expect(r.headers['x-amz-content-sha256'], sha256.convert(r.bodyBytes).toString());
          return f.httpRequest(r);
        }));
    try {
      final source = await File('${dir.path}/upload.ovb').writeAsBytes(payload);
      final prepared = Uint8List.fromList(utf8.encode(jsonEncode({...head, 'sha256': sha256.convert(payload).toString()})));
      final published = await store.publishPrepared(expected: await store.readHead(),
          preparedHead: prepared, snapshotFile: uploadSource(source, payload), authorize: (_, __) async {});
      S3SnapshotWriter writer(File file) => (offset, chunk) async {
        final output = await file.open(mode: FileMode.append);
        try { expect(await output.length(), offset); await output.writeFrom(chunk); }
        finally { await output.close(); }
      };
      final download = await File('${dir.path}/download.ovb').create();
      expect(await store.readSnapshot(published, writeSnapshot: writer(download)), isEmpty);
      expect(await download.readAsBytes(), payload);
      final history = await File('${dir.path}/history.ovb').create();
      await store.protectPrevious(published, () async {}, snapshotSource: () async => uploadSource(history, payload), writeSnapshot: writer(history));
      expect(f.objects['history/protected/v1/${'ab' * 32}/snapshot.ovb'], payload);
      f.objects[head['snapshot'] as String] = utf8.encode('OVB1 corrupt');
      final corrupt = await File('${dir.path}/corrupt.ovb').create();
      await expectLater(store.readSnapshot(published, writeSnapshot: writer(corrupt)),
          throwsA(isA<S3SyncException>().having((e) => e.code, 'code', S3Failure.invalidObject)));
    } finally { store.close(); await dir.delete(recursive: true); }
  });
  test(
      'bootstrap uses only entered credentials and bounded GETs: no device slot, no Agent binding before confirmation',
      () async {
    final f = Fixture()..seedBackup();
    final args = {
      'provider': awsS3Provider,
      ...config,
      's3_credentials': draft
    };
    final remote = await f.sync.invoke('webdavBootstrapRead', {}, args);
    expect(remote['head'], head);
    expect(remote.containsKey('remote_ovb'), false);
    expect(await f.files[(remote['remote_file'] as Map)['id']]!.readAsBytes(), utf8.encode('hello'));
    expect(f.wire,
        ['GET head.json', 'GET snapshots/credpivot_A.ovb', 'GET head.json']);
    expect(f.deviceOps, isEmpty);
    expect(f.active, isNull);
    await expectLater(f.sync.invoke('webdavBootstrapRead', {}, config),
        matcherFor('sync.s3.credentialsError'));
    f.exists = true;
    final count = f.wire.length;
    await expectLater(f.sync.invoke('webdavBootstrapRead', {}, args),
        matcherFor('sync.bootstrap.existing'));
    expect(f.wire.length, count);
    f.exists = false;
    f.denyAccess = true;
    await expectLater(f.sync.invoke('webdavBootstrapRead', {}, args),
        matcherFor('sync.errors.forbidden'));
    expect(f.deviceOps, isEmpty);
  });
  test(
      'cancel a new-device GET and refuse changed snapshot/incorrect generation before saving credentials',
      () async {
    final f = Fixture()..seedBackup();
    final args = {
      'provider': awsS3Provider,
      ...config,
      's3_credentials': draft
    };
    f.pauseRead = Completer<void>();
    f.entered = Completer<void>();
    final read = expectLater(f.sync.invoke('webdavBootstrapRead', {}, args),
        matcherFor('sync.errors.locked'));
    await f.entered!.future;
    f.sync.cancel();
    await read;
    f.pauseRead!.complete();
    await Future<void>.delayed(Duration.zero);
    f.unlocked = true;
    f.exists = true;
    final proof = {
      ...args,
      'restored_head': head,
      'restored_etag': '"head-1"',
      'restored_generation': f.gen
    };
    await expectLater(
        f.sync.invoke('s3BootstrapSave', {},
            {...proof, 'restored_generation': f.gen + 1}),
        matcherFor('sync.errors.locked'));
    f.etag['head.json'] = '"different"';
    await expectLater(f.sync.invoke('s3BootstrapSave', {}, proof),
        matcherFor('sync.bootstrap.changed'));
    expect(f.deviceOps, isEmpty);
    expect(f.active, isNull);
    expect(f.writes, 0);
  });
  testWidgets(
      'new device: typed credentials, decrypt preview, changed ETag stops, confirm activates once without AWS writes',
      (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 1000);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final f = Fixture()..seedBackup(), calls = <String>[];
    Future<void> settleFiles() async {
      // File channels use real asynchronous disk I/O, outside the widget fake clock.
      for (var i = 0; i < 200; i++) {
        await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
        await tester.pump(const Duration(milliseconds: 20));
        if (!tester.binding.hasScheduledFrame) return;
      }
      fail('ciphertext file operation did not settle');
    }
    const ch = MethodChannel('credpivot/agent');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(ch, (c) async {
      if(c.method=='cloudCredentialSigningReady')return true; // Positive configuration fixture only.
      if (c.method == 'unlockRestoredPassword') {
        final arg = c.arguments as Map;
        expect(arg['vault_id'], head['vault_id']);
        expect(arg['generation'], f.gen);
        expect(calls, contains('sync_bootstrap_activate'));
        f.unlocked = true;
        return true;
      }
      if (c.method != 'agentRequest')
        throw StateError('Unexpected native: ${c.method}');
      final r = jsonDecode(c.arguments as String) as Map;
      final op = r['type'] as String;
      calls.add(op);
      final Map<String, dynamic> reply;
      switch (op) {
        case 'status':
          reply = f.status;
          break;
        case 'sync_ciphertext_begin':
        case 'sync_ciphertext_inspect':
        case 'sync_ciphertext_read':
        case 'sync_ciphertext_write':
        case 'sync_ciphertext_end':
          reply = await f.agent(r.cast<String, dynamic>());
          break;
        case 'sync_bootstrap_cancel':
          reply = {'cancelled': true};
          break;
        case 'sync_bootstrap_prepare':
          expect(r['head'], head);
          expect(r.containsKey('remote_ovb'), false);
          expect(await f.files[(r['remote_file'] as Map)['id']]!.readAsBytes(), utf8.encode('hello'));
          expect(r['password'], 'fixture-master');
          reply = {
            'plan_id': 'p',
            'vault_id': head['vault_id'],
            'counts': {'login': 1}
          };
          break;
        case 'sync_bootstrap_activate':
          expect(f.exists, false);
          f.exists = true;
          f.gen++;
          reply = {
            'target_dir': '/synthetic/restored',
            'bootstrap_activated': true,
            'vault_id': head['vault_id'],
            'vault_lock_generation': f.gen
          };
          break;
        case 'sync_bootstrap_finish':
          expect(f.active, config);
          expect(f.records, isNotEmpty);
          expect(r.containsKey('template'), false);
          reply = {'connected': true};
          break;
        default:
          throw StateError('Unexpected Agent operation $op');
      }
      return jsonEncode({'type': 'ok', 'payload': reply});
    });
    addTearDown(() => messenger.setMockMethodCallHandler(ch, null));
    await tester.pumpWidget(MaterialApp(
        home: Scaffold(
            body: Builder(
                builder: (context) => TextButton(
                    onPressed: () {
                      openWebDavBootstrap(context,
                          onCreateTemplate: (_) =>
                              fail('no local creation on empty'),
                          aws: f.sync);
                    },
                    child: const Text('restore fixture'))))));
    await tester.tap(find.text('restore fixture'));
    await tester.pumpAndSettle();
    await tester.tap(find.byType(DropdownButtonFormField<String>).first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('sync.providers.s3').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('common.continue').last);
    await tester.pumpAndSettle();
    final fields = find.byType(TextField);
    for (final (i, text) in [
      target.region,
      target.bucket,
      target.prefix,
      draft.id,
      draft.secret,
      draft.token
    ].indexed) {
      await tester.enterText(fields.at(i), text);
    }
    await tester.tap(find.text('common.continue').last);
    await settleFiles();
    expect(find.text('sync.s3.bootstrapPassword'), findsOneWidget);
    expect(f.deviceOps, isEmpty);
    await tester.enterText(find.byType(TextField).last, 'fixture-master');
    await tester.tap(find.text('sync.bootstrap.decrypt'));
    await settleFiles();
    expect(calls, isNot(contains('sync_bootstrap_activate')));
    expect(f.records, isEmpty);
    expect(f.writes, 0);
    f.etag['head.json'] = '"tag2"';
    await tester.tap(find.text('sync.bootstrap.open'));
    await settleFiles();
    expect(calls, isNot(contains('sync_bootstrap_activate')));
    expect(f.deviceOps, isEmpty);
    await tester.tap(find.text('sync.bootstrap.decrypt'));
    await settleFiles();
    await tester.tap(find.text('sync.bootstrap.open'));
    await settleFiles();
    expect(calls.where((s) => s == 'sync_bootstrap_activate'), hasLength(1));
    expect(calls, contains('sync_bootstrap_finish'));
    expect(find.text('sync.s3.bootstrapConnected'), findsOneWidget);
    expect(f.wire.every((m) => m.startsWith('GET ')), true);
    expect(f.writes, 0);
    expect(f.deviceOps, ['s3StoreCredentials']);
    expect(f.agentLog.any((r) => r['type'] == 'sync_acknowledge'), false);
    await tester.tap(find.text('common.close'));
    await tester.pumpAndSettle();
  });

  testWidgets(
      'S3 defaults to AWS; selecting R2 requires its account and clears credentials',
      (tester) async {
    const channel=MethodChannel('credpivot/agent');
    final messenger=TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel,(c)async=>c.method=='cloudCredentialSigningReady' ? true : null);
    addTearDown(()=>messenger.setMockMethodCallHandler(channel,null));
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 960);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(MaterialApp(
        home: Scaffold(
            body: Builder(
                builder: (context) => TextButton(
                    onPressed: () {
                      WebDavSyncPage.configurationDraft(context);
                    },
                    child: const Text('open fixture'))))));
    await tester.tap(find.text('open fixture'));
    await tester.pumpAndSettle();
    await tester.tap(find.byType(DropdownButtonFormField<String>).first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('sync.providers.s3').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('common.continue').last);
    await tester.pumpAndSettle();
    expect(find.text('Amazon Web Services (AWS)'), findsOneWidget);
    final secretFields = tester
        .widgetList<TextField>(find.byType(TextField))
        .where((t) => t.obscureText)
        .toList();
    expect(secretFields, hasLength(3));
    for (final field in secretFields) {
      expect(field.controller!.text, isEmpty);
      expect(field.enableSuggestions, isFalse);
    }
    final firstSecret = find.byWidget(secretFields.first);
    await tester.enterText(firstSecret, 'synthetic-preexisting');
    await tester.tap(find.byType(DropdownButtonFormField<String>).last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Cloudflare R2').last);
    await tester.pumpAndSettle();
    expect(find.text('sync.s3.r2Account'), findsOneWidget);
    expect(find.text('sync.s3.region'), findsNothing);
    for (final text in tester
        .widgetList<TextField>(find.byType(TextField))
        .where((v) => v.obscureText)) {
      expect(text.controller!.text, isEmpty);
    }
    final navigator = tester.state<NavigatorState>(find.byType(Navigator));
    navigator.pop();
    await tester.pumpAndSettle();
    navigator.pop();
    await tester.pumpAndSettle();
  });

  test(
      'only device storage receives secrets; save probes without writing, failure restores previous sealed slot',
      () async {
    final f = Fixture()..exists=true..unlocked=true;
    final present = await f.save();
    expect(present, isNot(contains('s3_credentials')));
    expect(f.active, config);
    expect(jsonEncode(f.agentLog), isNot(contains('fixture-only')));
    expect(f.writes, 0);
    expect(jsonEncode(present), isNot(contains('fixture-only')));
    expect(draft.toString(), isNot(contains('fixture-only')));
    final old = f.records[target.location];
    f.failConfigure = true;
    await expectLater(
        f.save(S3DraftCredentials('ROTATED_FIXTURE', 'other-secret')),
        matcherFor('settings-failed'));
    expect(f.records[target.location], old);
    await expectLater(
        f.sync.invoke('webdavRemove', present), matcherFor('settings-failed'));
    expect(f.records[target.location], old);
    expect(f.active, config);
    f.failConfigure = false;
    await f.sync.invoke('webdavRemove', present);
    expect(f.records, isEmpty);
    expect(f.active, isNull);
    expect(f.writes, 0);
  });
  test('unconfirmed S3 write refuses unlink before touching credentials; successful detach never rebinds on cleanup failure',()async{
    final f=Fixture()..exists=true..unlocked=true;
    final present=await f.save();f.dropReply=true;
    await expectLater(f.sync.invoke('webdavPublish',present,f.publish),matcherFor('sync.s3.uncertain'));
    f.pending=true; f.deviceOps.clear(); final original=f.records[target.location];
    await expectLater(f.sync.invoke('webdavRemove',present),matcherFor('sync.s3.confirmPending'));
    expect(f.deviceOps,isEmpty);expect(f.records[target.location],original);expect(f.active,config);
    f.pending=false;f.failCleanup=true;
    final detached=await f.sync.invoke('webdavRemove',present);
    expect(detached['credential_cleanup_pending'],true);expect(f.active,isNull);expect(f.records[target.location],original);
    expect(f.deviceOps,['s3ForgetCredentials']);
  });
  test('S3 current preview signs only live reads and a failed proof never creates archive or pending write',() async {
    final f=Fixture()..exists=true..unlocked=true;final s=await f.save();f.seedBackup();f.currentOnly=true;
    final initial=Map.of(f.objects);final a={'plan_id':'synthetic-plan','location':target.location};
    await f.sync.invoke('s3ProtectPrevious',s,a);
    final proof=f.agentLog.lastWhere((e)=>e['type']=='sync_s3_verify')['proof'] as Map;
    expect(proof['purpose'],'current');expect(proof['archived'],isNull);
    f.proofFails=true;await expectLater(f.sync.invoke('s3ProtectPrevious',s,a),matcherFor('sync.s3.changed'));
    expect(f.objects,initial);expect(f.writes,0);
  });
  test('403 on first save cannot stage a credential or configure a target',
      () async {
    final f = Fixture()..denyAccess = true;
    await expectLater(f.save(), matcherFor('sync.errors.forbidden'));
    expect(f.records, isEmpty);
    expect(f.active, isNull);
    expect(f.writes, 0);
  });
  test(
      'uncertain publication is reconciled read-only; old preview and protected old head cannot be written',
      () async {
    final f = Fixture(), s = await f.save();
    f.dropReply = true;
    await expectLater(f.sync.invoke('webdavPublish', s, f.publish),
        matcherFor('sync.s3.uncertain'));
    expect(f.writes, 2);
    final reconciled =
        await f.sync.invoke('webdavPublish', s, {...f.publish, 'resume': true});
    expect(reconciled['published'], true);
    expect(f.writes, 2);
    final remote = await f.sync.invoke('webdavRead', s);
    expect(remote.containsKey('remote_ovb'), false);
    expect(await f.files[(remote['remote_file'] as Map)['id']]!.readAsBytes(), utf8.encode('hello'));
    expect(remote['head'], head);
    await expectLater(f.sync.invoke('webdavPublish', s, f.publish),
        matcherFor('sync.s3.changed'));
    f.protect = true;
    await expectLater(
        f.sync.invoke('webdavPublish', s, {
          ...f.publish,
          'expected_head': head,
          'etag': remote['etag'],
          'head': {...head, 'revision': 'B', 'parent': 'A'}
        }),
        matcherFor('sync.s3.protectedPending'));
    expect(f.writes, 2);
    expect(f.agentLog.any((r) => r['type'] == 'sync_acknowledge'), false);
  });
  test(
      'protected archive is create-only; an incorrect preexisting blob can never grant local apply',
      () async {
    final f = Fixture(), s = await f.save();
    f.seedBackup();
    f.protect = true;
    final prefix = 'history/protected/v1/${head['mac']}';
    f.objects['$prefix/snapshot.ovb'] = utf8.encode('existing fixture');
    f.etag['$prefix/snapshot.ovb'] = '"old"';
    await expectLater(
        f.sync.invoke('s3ProtectPrevious', s, {'plan_id': 'fixture-plan'}),
        matcherFor('sync.errors.integrity'));
    expect(utf8.decode(f.objects['$prefix/snapshot.ovb']!), 'existing fixture');
    expect(f.writes, 0);
    expect(f.etag['head.json'], '"head-1"');
    expect(
        f.agentLog.any((x) =>
            x['type'] == 'sync_apply' || x['type'] == 'sync_apply_prepared' || x['type'] == 'sync_acknowledge'),
        isFalse);
    final ok = Fixture(), bound = await ok.save();
    ok.seedBackup();
    ok.protect = true;
    await ok.sync
        .invoke('s3ProtectPrevious', bound, {'plan_id': 'fixture-plan'});
    await ok.sync
        .invoke('s3ProtectPrevious', bound, {'plan_id': 'fixture-plan'});
    expect(ok.writes, 2);
    expect(ok.objects['$prefix/head.json'], ok.objects['head.json']);
    expect(ok.wire.any((x) => x.startsWith('DELETE')), false);
  });
  test('lock during a read cannot complete under a new session', () async {
    final f = Fixture(), s = await f.save();
    f.entered = Completer<void>();
    f.pauseRead = Completer<void>();
    final result = expectLater(
        f.sync.invoke('webdavRead', s), matcherFor('sync.errors.locked'));
    await f.entered!.future;
    f.sync.cancel();
    await result;
    f.pauseRead!.complete();
    expect(f.writes, 0);
  });
  test(
      'manual controller waits for Apply and ACKs only after read-back; never calls cleanup',
      () async {
    final f = Fixture(), s = await f.save(), commands = <String>[];
    final controller = WebDavSync(awsS3: f.sync)..unlocked = true;
    const channel = MethodChannel('credpivot/agent');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (c) async {
      if (c.method == 'beginVaultOperation') return 'fixture-operation';
      if (c.method == 'endVaultOperation' ||
          c.method == 'cancelVaultOperations') {
        return null;
      }
      if (c.method == 'syncHostInfo') return <String, dynamic>{};
      if(c.method=='syncMemorySample')return null;
      final worker=c.method=='sessionSyncWork';
      if (!worker && c.method != 'agentRequest') throw StateError('Unexpected sync method');
      final r = worker ? (c.arguments as Map)['request'] as Map : jsonDecode(c.arguments as String) as Map;
      final type = r['type'] as String;
      commands.add(type);
      if ((type == 'sync_apply' || type == 'sync_apply_prepared') && r['output_file'] is Map) {
        await f.files[(r['output_file'] as Map)['id']]!.writeAsBytes(utf8.encode('hello'));
      }
      final result = switch (type) {
        'sync_ciphertext_begin' || 'sync_ciphertext_inspect' || 'sync_ciphertext_read' || 'sync_ciphertext_write' || 'sync_ciphertext_end' => await f.agent(r.cast<String, dynamic>()),
        'status' => {'unlocked': true, 'vault_lock_generation': f.gen},
        'app_settings_get' => {
            'settings': {awsS3Provider: config}
          },
        'sync_policy_get' => {'policy': defaultSyncScopes()},
        'sync_status' => {
            'connected': true,
            'location': s['location'],
            'pending_upload': false
          },
        'sync_prepare' => {'plan_id': 'fixture-plan', 'conflicts': []},
        'sync_backup_for_plan' => {'backup_ticket':'test-ticket','backup_required':false},
        'sync_apply' || 'sync_apply_prepared' => {
            'no_upload': false,
            'changed': false,
            'head': head,
            'ovb_file': r['output_file'],
            'ovb_bytes': 5,
          },
        'sync_acknowledge' => {'acknowledged': true},
        _ => throw StateError('Unexpected $type'),
      };
      if (type == 'sync_acknowledge') {
        expect(f.wire.takeLast(3), [
          'GET head.json',
          'GET snapshots/credpivot_A.ovb',
          'GET head.json'
        ]);
      }
      final reply={'type':'ok','payload':result};
      return worker ? reply : jsonEncode(reply);
    });
    addTearDown(() {
      controller.dispose();
      messenger.setMockMethodCallHandler(channel, null);
    });
    await AgentBridge.request({'type': 'status'});
    await controller.check();
    expect(controller.error, isEmpty);
    expect(controller.hasPreview, true);
    expect(f.writes, 0);
    expect(commands, isNot(contains('sync_apply')));
    await controller.apply('fixture-plan');
    expect(controller.error, isEmpty);
    expect(f.writes, 2);
    expect(commands.where((x) => x == 'sync_acknowledge'), hasLength(1));
    expect(f.wire.any((e) => e.startsWith('DELETE')), isFalse);
  });
}

extension<T> on List<T> {
  List<T> takeLast(int n) => sublist(length - n);
}
