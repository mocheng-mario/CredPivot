import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:credpivot_macos/agent_bridge.dart';
import 'package:credpivot_macos/android_webdav.dart';
import 'package:credpivot_macos/sync_scopes.dart';
import 'package:credpivot_macos/webdav_sync.dart';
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

  for (final initialRace in Race.values) {
    test('WebDAV concurrent write: ${initialRace.name}', () async {
      final profile = await home.createTemp('profile-');
      final dav = _Dav(initialRace);
      final server = await HttpServer.bindSecure(InternetAddress.loopbackIPv4, 0, serverContext);
      server.listen(dav.handle);
      addTearDown(() => server.close(force: true));
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      String digest(List<int> bytes) => bytes.fold<int>(0, (h, b) => (h * 31 + b) & 0x7fffffff).toRadixString(16).padLeft(64, '0');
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
              'status' => {'unlocked': true},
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
        final archive = utf8.encode('synthetic encrypted snapshot');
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
          expect((await transport.invoke('webdavRead'))['head'], head);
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
            expect((await transport.invoke('webdavRead'))['head'], head);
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
