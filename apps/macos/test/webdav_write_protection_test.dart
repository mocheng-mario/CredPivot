import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:credpivot_macos/agent_bridge.dart';
import 'package:credpivot_macos/android_webdav.dart';
import 'package:credpivot_macos/sync_scopes.dart';
import 'package:credpivot_macos/webdav_sync.dart';
import 'package:credpivot_macos/sync_ciphertext.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

enum Race { guarded, bothAccepted, limited, wrongReadback }

class _RealHttp extends HttpOverrides {}

// Native calls are stubbed; the Android transport uses real HTTPS against this test server.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('credpivot/agent');
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  late Directory home;
  late SecurityContext serverContext;
  late String certificatePem;
  var fileSerial = 0;
  final ciphertextFiles = <String, File>{};
  Future<Map<String, dynamic>> fileRequest(Map request) async {
    if (request['type'] == 'sync_ciphertext_begin') {
      final id = 'test-${++fileSerial}';
      final file = await File('${home.path}/$id.ovb').create();
      ciphertextFiles[id] = file;
      return {'file': {'id': id, 'generation': request['generation'] ?? 1}, 'path': file.path, 'bytes': 0};
    }
    final id = (request['file'] as Map)['id'];
    if (request['type'] == 'sync_ciphertext_end') {
      await ciphertextFiles.remove(id)?.delete(); return {'released': true};
    }
    if (request['type'] == 'sync_ciphertext_write') {
      final output = await ciphertextFiles[id]!.open(mode: FileMode.append);
      try { expect(await output.length(), request['offset']); await output.writeFrom(base64Decode(request['bytes'] as String)); }
      finally { await output.close(); }
      return {'written': true};
    }
    final file = ciphertextFiles[id]!, data = await file.readAsBytes();
    if (request['type'] == 'sync_ciphertext_read') {
      final offset = request['offset'] as int, length = request['length'] as int;
      expect(data.length, request['expected_bytes']);
      return {'bytes': base64Encode(data.sublist(offset, offset + length))};
    }
    return {'file': request['file'], 'path': file.path, 'bytes': data.length, 'sha256': sha256.convert(data).toString()};
  }

  setUpAll(() async {
    home = await Directory.systemTemp.createTemp('credpivot-dav-');
    addTearDown(() => home.delete(recursive: true));
    final cert = '${home.path}/cert.pem', key = '${home.path}/key.pem';
    final generated = await Process.run('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
      '-keyout', key, '-out', cert,
    ]);
    expect(generated.exitCode, 0, reason: '${generated.stderr}');
    serverContext = SecurityContext()..useCertificateChain(cert)..usePrivateKey(key);
    certificatePem = await File(cert).readAsString();
  });

  test('head-only WebDAV on loopback HTTPS reads exactly the index, including missing index',() async {
    final server=await HttpServer.bindSecure(InternetAddress.loopbackIPv4,0,serverContext);
    addTearDown(()=>server.close(force:true));
    addTearDown(()=>messenger.setMockMethodCallHandler(channel,null));
    final paths=<String>[];
    bool present=true;
    final head={'format':'credpivot-sync','version':1,'snapshot':'snapshots/credpivot_test.ovb',
      'revision':'synthetic-version','sha256':'1'*64};
    server.listen((req) async {
      paths.add('${req.method} ${req.uri.path}');
      if(req.uri.path!='/dav/head.json' || req.method!='GET'){req.response.statusCode=405;}
      else if(!present){req.response.statusCode=404;}
      else{req.response.headers.set('etag','"test-1"');req.response.write(jsonEncode(head));}
      await req.response.close();
    });
    final config={'root':'https://127.0.0.1:${server.port}/dav/', 'location':'a'*64,'username':'synthetic','provider':'custom'};
    final policy=defaultSyncScopes();
    messenger.setMockMethodCallHandler(channel,(c)async{
      if(c.method=='agentRequest'){
        final req=jsonDecode(c.arguments as String) as Map;
        expect(req['type'],'sync_compatibility_access');
        return jsonEncode({'type':'ok','payload':{'webdav':config,'policy':policy}});
      }
      if(c.method=='androidSecureReadForSyncCheck')return 'test-only';
      throw StateError('unexpected native operation: ${c.method}');
    });
    await HttpOverrides.runZoned(()async{
      final transport=AndroidWebDav();
      await expectLater(transport.invoke('webdavRead',{'head_only':true,'expected_location':'other'}),
          throwsA(isA<PlatformException>().having((e)=>e.code,'scope','sync.errors.configuration')));
      expect(paths,isEmpty,reason:'a changed binding must be rejected before any HTTP request');
      final read=await transport.invoke('webdavRead',{'head_only':true,'expected_location':config['location']});
      expect(read['head'],head);expect(read['head_only'],true);expect(read.containsKey('remote_ovb'),false);
      present=false;expect((await transport.invoke('webdavRead',{'head_only':true}))['empty'],true);
      expect(paths,['GET /dav/head.json','GET /dav/head.json']);
    },createHttpClient:(_)=>_RealHttp().createHttpClient(SecurityContext())..findProxy=((_)=>'DIRECT')
      ..badCertificateCallback=(cert,host,port)=>host=='127.0.0.1' && port==server.port && cert.pem.trim()==certificatePem.trim());
  });

  for (final corruptHash in [false, true]) {
    test('Android WebDAV streams ciphertext over loopback HTTPS: corruptHash=$corruptHash', () async {
      // 实际 HTTPS 与文件 I/O 走 Android 生产传输；只替换 Agent/安全存储边界。
      final server = await HttpServer.bindSecure(InternetAddress.loopbackIPv4, 0, serverContext);
      addTearDown(() => server.close(force: true));
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      final payload = Uint8List.fromList([...utf8.encode('OVB1'), ...List<int>.filled(128 * 1024, 7)]);
      final head = {'format': 'credpivot-sync', 'version': 1, 'revision': 'fixture-version',
        'snapshot': 'snapshots/credpivot_test.ovb',
        'sha256': corruptHash ? '0' * 64 : sha256.convert(payload).toString()};
      final paths = <String>[];
      server.listen((request) async {
        paths.add('${request.method} ${request.uri.path}');
        if (request.method != 'GET') {
          request.response.statusCode = 405;
        } else if (request.uri.path == '/dav/head.json') {
          request.response.headers.set('etag', '"fixture-1"');
          request.response.write(jsonEncode(head));
        } else if (request.uri.path == '/dav/snapshots/credpivot_test.ovb') {
          request.response.add(payload.sublist(0, 2));
          await request.response.flush();
          request.response.add(payload.sublist(2));
        } else {
          request.response.statusCode = 404;
        }
        await request.response.close();
      });
      final config = {'root': 'https://127.0.0.1:${server.port}/dav/',
        'location': 'a' * 64, 'username': 'fixture', 'provider': 'custom'};
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'androidSecureReadForSyncCheck') return 'fixture-only';
        if (call.method == 'androidDavParse') return jsonDecode(utf8.decode(call.arguments as Uint8List));
        if (call.method == 'agentRequest') {
          final request = jsonDecode(call.arguments as String) as Map;
          final Map<String, dynamic> value;
          switch (request['type']) {
            case 'sync_compatibility_access':
              value = {'webdav': config, 'policy': defaultSyncScopes()};
              break;
            case 'status':
              value = {'unlocked': true, 'vault_lock_generation': 1};
              break;
            case 'sync_ciphertext_begin':
            case 'sync_ciphertext_inspect':
            case 'sync_ciphertext_read':
            case 'sync_ciphertext_write':
            case 'sync_ciphertext_end':
              value = await fileRequest(request);
              break;
            default:
              throw StateError('unexpected file transfer operation: ${request['type']}');
          }
          return jsonEncode({'type': 'ok', 'payload': value});
        }
        throw StateError('unexpected native operation: ${call.method}');
      });
      await HttpOverrides.runZoned(() async {
        final result = AndroidWebDav().invoke('webdavRead', {'compatibility_only': true});
        if (corruptHash) {
          await expectLater(result, throwsA(isA<PlatformException>()
              .having((e) => e.code, 'code', 'sync.errors.integrity')));
        } else {
          final read = await result;
          expect(read.containsKey('remote_ovb'), isFalse);
          expect(read['remote_bytes'], payload.length);
          final ticket = read['remote_file'] as Map;
          expect(await ciphertextFiles[ticket['id']]!.readAsBytes(), payload);
          await SyncCiphertext.release(ticket);
        }
        expect(ciphertextFiles, isEmpty);
        expect(paths, ['GET /dav/head.json', 'GET /dav/snapshots/credpivot_test.ovb']);
      }, createHttpClient: (_) => _RealHttp().createHttpClient(SecurityContext())..findProxy = ((_) => 'DIRECT')
        ..badCertificateCallback = (cert, host, port) => host == '127.0.0.1' && port == server.port && cert.pem.trim() == certificatePem.trim());
    });
  }

  for (final initialRace in Race.values) {
    test('WebDAV concurrent write: ${initialRace.name}', () async {
      final profile = await home.createTemp('profile-');
      final dav = _Dav(initialRace);
      final server = await HttpServer.bindSecure(InternetAddress.loopbackIPv4, 0, serverContext);
      server.listen(dav.handle);
      addTearDown(() => server.close(force: true));
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      String digest(List<int> bytes) => sha256.convert(bytes).toString();
      final policy = {for (final scope in ['vault', 'browser', 'macos', 'android'])
        scope: {'upload': scope == 'vault', 'download': scope == 'vault'}};
      final draft = {'server_url': 'https://127.0.0.1:${server.port}/dav/', 'directory': '',
        'username': 'test', 'password': 'test-app-password', 'sync_policy': policy, 'interval_seconds': 300};
      Map<String, dynamic> settings = {};
      messenger.setMockMethodCallHandler(channel, (call) async {
        switch (call.method) {
          case 'androidPaths': return {'home': profile.path};
          case 'androidSha256': return digest(call.arguments as Uint8List);
          case 'androidDavParse': return jsonDecode(utf8.decode(call.arguments as Uint8List));
          case 'androidSecureRead': return draft['password'];
          case 'androidSecureWrite': case 'androidWebDavError': return null;
          case 'agentRequest':
            final request = jsonDecode(call.arguments as String) as Map;
            final payload = switch (request['type']) {
              'status' => {'unlocked': true, 'vault_lock_generation': 1},
              'sync_ciphertext_begin' || 'sync_ciphertext_inspect' || 'sync_ciphertext_read' || 'sync_ciphertext_write' || 'sync_ciphertext_end' => await fileRequest(request),
              'sync_policy_get' => {'policy': policy},
              'app_settings_get' => {'settings': settings},
              'app_settings_set' => (settings = Map<String, dynamic>.from(request['settings'] as Map)),
              _ => <String, dynamic>{},
            };
            return jsonEncode({'type': 'ok', 'payload': payload});
          default: throw StateError('Unexpected call ${call.method}');
        }
      });
      await HttpOverrides.runZoned(() async {
        var transport = AndroidWebDav();
        // Establish a valid connection so a subsequent failed probe must invalidate an old pass.
        dav.race = Race.guarded;
        final saved = await transport.invoke('webdavSave', {...draft, 'verify': true});
        dav.race = initialRace;
        final raceTest = transport.invoke('webdavTest', draft);
        if (initialRace == Race.guarded) {
          expect((await raceTest)['ok'], true);
        } else {
          final code = initialRace == Race.limited ? 'sync.errors.rateLimited' : 'sync.errors.probeMatchConcurrent';
          await expectLater(raceTest, throwsA(isA<PlatformException>().having((e) => e.code, 'code', code)));
        }
        const snapshot = '/dav/snapshots/credpivot_test.ovb';
        final archive = utf8.encode('OVB1synthetic encrypted snapshot');
        final head = {'format': 'credpivot-sync', 'version': 1, 'snapshot': 'snapshots/credpivot_test.ovb',
          'sha256': digest(archive), 'revision': 'r1', 'lineage': {'sequence': 1, 'recent': []}};
        final publish = {'location': saved['location'], 'head': head, 'ovb': base64Encode(archive)};
        if (initialRace == Race.bothAccepted || initialRace == Race.wrongReadback) {
          expect((await transport.invoke('webdavSettings'))['writes_paused'], true);
          final blocked = throwsA(isA<PlatformException>().having(
            (e) => e.code, 'code', 'sync.errors.probeMatchConcurrent'));
          await expectLater(transport.invoke('webdavPublish', publish), blocked);
          transport = AndroidWebDav(); // Reload the persisted guard with no cached verification.
          expect((await transport.invoke('webdavSettings'))['writes_paused'], true);
          await expectLater(transport.invoke('webdavPublish', publish), blocked);
          expect(dav.commitWrites, 0);
          dav.files['/dav/head.json'] = utf8.encode(jsonEncode(head));
          dav.files[snapshot] = archive;
          final read = await transport.invoke('webdavRead');
          expect(read['head'], head);
          expect(read.containsKey('remote_ovb'), false);
          await SyncCiphertext.release(read['remote_file']);
          dav.race = Race.guarded;
          expect((await transport.invoke('webdavTest', draft))['ok'], true);
          expect((await transport.invoke('webdavSettings'))['writes_paused'], true);
          expect((await transport.invoke('webdavSave', {...draft, 'verify': false}))['writes_paused'], false);
          expect((await AndroidWebDav().invoke('webdavSettings'))['writes_paused'], false);
          if (initialRace == Race.wrongReadback) {
            await File('${profile.path}/.credpivot/webdav-probes.json').writeAsString('broken journal');
            transport = AndroidWebDav();
            final paused = await transport.invoke('webdavSettings');
            expect(paused['writes_paused'], true);
            expect(paused['write_pause_reason'], 'sync.errors.probeJournal');
            final read = await transport.invoke('webdavRead');
          expect(read['head'], head);
          expect(read.containsKey('remote_ovb'), false);
          await SyncCiphertext.release(read['remote_file']);
            await expectLater(transport.invoke('webdavPublish', publish), throwsA(isA<PlatformException>().having(
                (e) => e.code, 'code', 'sync.errors.probeJournal')));
            expect((await transport.invoke('webdavRemove'))['removed'], true);
            expect((await transport.invoke('webdavSettings'))['location'], isNull);
          }
        } else {
          expect((await transport.invoke('webdavSettings'))['writes_paused'], false);
        }
        expect(dav.commitWrites, 0);
      }, createHttpClient: (_) => _RealHttp().createHttpClient(SecurityContext())
        ..findProxy = ((_) => 'DIRECT')
        ..badCertificateCallback = (cert, host, port) =>
            host == '127.0.0.1' && port == server.port && cert.pem.trim() == certificatePem.trim());
    });
  }

  for (final outcome in ['success', 'apply_expired', 'cancel', 'locked', 'binding_changed', 'expired_again', 'automatic']) {
    test('sync authorization retry keeps session and one-attempt boundary: $outcome', () async {
      final sync = WebDavSync()..unlocked = true;
      final requests = <String>[];
      var backupCalls = 0, applyCalls = 0, authentications = 0;
      addTearDown(sync.dispose);
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      messenger.setMockMethodCallHandler(channel, (call) async {
        requests.add(call.method);
        switch (call.method) {
          case 'beginVaultOperation': return 'synthetic-auth-session';
          case 'endVaultOperation': return null;
          case 'syncHostInfo': return <String, dynamic>{};
          case 'webdavSettings': return {'location': 'test', 'writes_paused': true};
          case 'webdavRead': return {'location': 'test', 'head': {'revision': 'r1'}};
          case 'syncMemorySample': return null;
          case 'webdavCancel': case 'googleDriveCancelTransfers': return <String, dynamic>{};
          case 'sessionSyncWork': case 'agentRequest':
            final worker = call.method == 'sessionSyncWork';
            final request = worker ? (call.arguments as Map)['request'] as Map : jsonDecode(call.arguments as String) as Map;
            final type = request['type'] as String;requests.add(type);
            final first = Platform.isMacOS && outcome != 'apply_expired' ? 'sync_backup_for_plan'
                : Platform.isMacOS ? 'sync_apply_prepared' : 'sync_apply';
            if (type == 'sync_backup_for_plan') backupCalls++;
            if (type == 'sync_apply' || type == 'sync_apply_prepared') applyCalls++;
            final attempt = type == 'sync_backup_for_plan' ? backupCalls : applyCalls;
            if (type == first && attempt == 1 || outcome == 'expired_again' && applyCalls > 0 &&
                (type == 'sync_apply' || type == 'sync_apply_prepared')) {
              final error = {'type': 'err', 'code': 'auth_required', 'message': 'test.authRequired'};
              return worker ? error : jsonEncode(error);
            }
            final payload = switch (type) {
              'status' => {'unlocked': true, 'vault_lock_generation': 1},
              'sync_ciphertext_begin' || 'sync_ciphertext_inspect' || 'sync_ciphertext_read' || 'sync_ciphertext_write' || 'sync_ciphertext_end' => await fileRequest(request),
              'app_settings_get' => {'settings': <String, dynamic>{}},
              'sync_policy_get' => {'policy': defaultSyncScopes()},
              'sync_status' => {'connected': true, 'location': 'test'},
              // Keep manual cases in preview until the user-facing choice operation completes.
              'sync_prepare' => {'plan_id': 'auth-plan', 'conflicts': outcome == 'automatic' ? [] : [{'key': 'i:fixture'}]},
              'sync_resolve' => {'plan_id': 'auth-plan', 'conflicts': [], 'decisions': request['decisions']},
              'sync_backup_for_plan' => {'backup_ticket': 'test-ticket', 'backup_required': true},
              'sync_apply' || 'sync_apply_prepared' => {'no_upload': true, 'changed': false},
              _ => throw StateError('Unexpected request $type'),
            };
            final response = {'type': 'ok', 'payload': payload};
            return worker ? response : jsonEncode(response);
          default: throw StateError('Unexpected call ${call.method}');
        }
      });
      await AgentBridge.request({'type': 'status'});
      await sync.check();
      if (outcome != 'automatic') {
        expect(sync.error, isEmpty);expect(sync.preview['plan_id'], 'auth-plan');
        await sync.choose('i:fixture', 'local');
        expect(sync.error, isEmpty);expect(sync.conflicts, isEmpty);
        await sync.apply('auth-plan', reauthenticate: () async {
          authentications++;
          if (outcome == 'locked') sync.setUnlocked(false);
          if (outcome == 'binding_changed') sync.settings = {...sync.settings, 'location': 'other'};
          return outcome != 'cancel';
        });
      }
      expect(authentications, outcome == 'automatic' ? 0 : 1);
      if (['cancel', 'locked', 'binding_changed', 'automatic'].contains(outcome)) {
        expect(backupCalls + applyCalls, 1, reason: 'no work may resume after refusal or session change');
      } else if (outcome == 'apply_expired') {
        expect(backupCalls, Platform.isMacOS ? 1 : 0);expect(applyCalls, 2);expect(sync.error, isEmpty);
      } else {
        expect(backupCalls, Platform.isMacOS ? 2 : 0);expect(applyCalls, Platform.isMacOS ? 1 : 2);
        expect(sync.error.isEmpty, outcome != 'expired_again');
      }
      expect(requests, isNot(contains('webdavPublish')));
      expect(ciphertextFiles, isEmpty, reason: 'the output ticket must be released on every exit');
    });
  }

  test('paused connection applies a download-only plan and reports no upload', () async {
    final sync = WebDavSync()..unlocked = true;
    final requests = <String>[];
    addTearDown(sync.dispose);
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    messenger.setMockMethodCallHandler(channel, (call) async {
      requests.add(call.method);
      switch (call.method) {
        case 'beginVaultOperation': return 'synthetic-webdav-session';
        case 'endVaultOperation': return null;
        case 'syncHostInfo': return <String, dynamic>{};
        case 'webdavSettings': return {'location': 'test', 'writes_paused': true};
        case 'webdavRead': return {'location': 'test', 'head': {'revision': 'r1'}};
        case 'syncMemorySample': return null;
        case 'sessionSyncWork':
        case 'agentRequest':
          final worker=call.method=='sessionSyncWork';
          final request = worker ? (call.arguments as Map)['request'] as Map : jsonDecode(call.arguments as String) as Map;
          final type = request['type'] as String;
          requests.add(type);
          final payload = switch (type) {
            'status' => {'unlocked': true, 'vault_lock_generation': 1},
            'sync_ciphertext_begin' || 'sync_ciphertext_inspect' || 'sync_ciphertext_read' || 'sync_ciphertext_write' || 'sync_ciphertext_end' => await fileRequest(request),
            'app_settings_get' => {'settings': <String, dynamic>{}},
            'sync_policy_get' => {'policy': defaultSyncScopes()},
            'sync_status' => {'connected': true, 'location': 'test'},
            'sync_prepare' => request['download_only'] == true
                ? {'plan_id': 'read-only'} : throw StateError('Upload plan requested'),
            'sync_backup_for_plan' => {'backup_ticket':'test-ticket','backup_required':true},
            'sync_apply' || 'sync_apply_prepared' => {'no_upload': true, 'changed': false},
            _ => throw StateError('Unexpected request $type'),
          };
          final result={'type':'ok','payload':payload};
          return worker ? result : jsonEncode(result);
        default: throw StateError('Unexpected call ${call.method}');
      }
    });
    // The macOS operation guard requires the generation from an actual status reply.
    await AgentBridge.request({'type': 'status'});
    await sync.check();
    expect(sync.error, isEmpty);
    expect(sync.writesPaused, true);
    expect(sync.lastResult, 'sync.status.downloadChecked');
    expect(requests, containsAllInOrder(['sync_backup_for_plan','sync_apply_prepared']));
    expect(requests, isNot(contains('webdavPublish')));
  });
}

class _Dav {
  _Dav(this.race);
  Race race;
  final files = <String, List<int>>{};
  final dirs = <String>{'/dav/'};
  final versions = <String, int>{};
  final attempts = <String, int>{};
  int commitWrites = 0;
  String tag(String path) => '"${versions[path] ?? 0}"';

  Future<void> handle(HttpRequest request) async {
    final path = request.uri.path, reply = request.response;
    final body = await request.fold<List<int>>([], (result, chunk) => result..addAll(chunk));
    int status;
    List<int>? responseBody;
    switch (request.method) {
      case 'PROPFIND':
        status = dirs.contains(path) ? 207 : 404;
        if (status == 207) {
          final depthOne = request.headers.value('depth') == '1';
          responseBody = utf8.encode(jsonEncode([
            {'href': path, 'collection': true},
            if (depthOne) for (final file in files.keys.where((p) => p.startsWith(path)))
              {'href': file, 'collection': false},
          ]));
        }
      case 'MKCOL': status = dirs.add(path) ? 201 : 405;
      case 'GET':
        status = files.containsKey(path) ? 200 : 404;
        if (status == 200) {
          reply.headers.set('etag', tag(path));
          responseBody = race == Race.wrongReadback && attempts[path] == 5 ? [0] : files[path]!;
        }
      case 'PUT':
        if (path == '/dav/head.json') commitWrites++;
        final match = request.headers.value('if-match');
        final attempt = match == null ? 0 : attempts.update(path, (n) => n + 1, ifAbsent: () => 1);
        if (attempt >= 4 && path.endsWith('/probe') && race == Race.limited) {
          status = 429;
          reply.headers.set('retry-after', '60');
        } else if (match != null && match != tag(path) && !(attempt == 5 && race == Race.bothAccepted)) {
          status = 412;
        } else {
          status = files.containsKey(path) ? 204 : 201;
          files[path] = body;
          versions.update(path, (n) => n + 1, ifAbsent: () => 1);
        }
      case 'MOVE':
        final destination = Uri.parse(request.headers.value('destination')!).path;
        if (destination == '/dav/head.json') commitWrites++;
        if (files.containsKey(destination)) { status = 412; }
        else { files[destination] = files.remove(path)!; status = 201; }
      case 'DELETE': status = files.remove(path) != null || dirs.remove(path) ? 204 : 404;
      default: status = 405;
    }
    reply.statusCode = status;
    if (responseBody != null) reply.add(responseBody);
    await reply.close();
  }
}
