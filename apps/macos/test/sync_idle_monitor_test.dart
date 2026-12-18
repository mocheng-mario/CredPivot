import '../lib/google_drive_sync.dart';
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:credpivot_macos/agent_bridge.dart';
import 'package:credpivot_macos/webdav_sync.dart';
import 'package:credpivot_macos/sync_schedule.dart';
import 'package:credpivot_macos/sync_monitor.dart';
import 'package:credpivot_macos/sync_scopes.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test('foreground bursts, unlock and a local change share one monotonic deadline',(){
    var t=Duration.zero;
    final s=SyncSchedule(now:()=>t);
    s.wake('unlock');expect(s.ready,true);
    s.started();s.finished(const Duration(minutes:5));
    for(var i=1;i<60;i++){t=Duration(seconds:i);s.wake('foreground');expect(s.ready,false);}
    t=const Duration(seconds:60);expect(s.ready,true);
    s.started();s.changed();s.finished(const Duration(minutes:5));
    expect(s.cause,'local');s.wake('foreground');expect(s.ready,false);
    t=const Duration(seconds:75);expect(s.ready,true);
    s.started();s.finished(const Duration(minutes:5));s.resetSession();s.wake('unlock');expect(s.ready,false);
    t=const Duration(seconds:135);expect(s.ready,true);
  });

  test('monitor durations stay short and network totals drop unknown fields',(){
    expect(formatSyncDuration(37),'37 ms');
    expect(formatSyncDuration(1925),'1.9 秒');
    expect(formatSyncDuration(12930),'12.9 秒');
    expect(formatSyncDuration(371589),'6 分 11 秒');
    final raw={'count':1,'missing':1,'partial':0,'wait_us':369000000,'body_us':0,'rx':0,'tx':0};
    expect(SyncMonitor.networkNumbers({...raw,'url':'secret'}),raw);
    expect(SyncMonitor.networkNumbers({...raw,'count':0}),isNull);
    expect(SyncMonitor.networkNumbers(null),isNull);
  });

  test('cleanup keeps only bounded anonymous aggregates; empty, missing and cleared runs differ',()async{
    final values={'count':2,'missing':0,'partial':1,'wait_us':1950000,'body_us':32000,'rx':12800,'tx':180};
    final m=SyncMonitor(sample:(id,step,stage)async=>step=='end'?{'cleanup_http':{
      'listing':{...values,'arbitrary':'never-retain'},'snapshot':{...values,'rx':-1},'auth':values,
      'non-whitelist-object':values}}:null);
    final row=await m.begin('manual');expect(m.cleanupMeter,isNull);m.stage('cleanup');expect(m.cleanupMeter,row.id);
    await m.finish(row,failed:false,cancelled:false);
    final groups=m.rows.single.cleanupHttp!;
    expect(groups.keys.toSet(),{'listing','auth'});expect(groups['listing'],values);
    expect(groups['auth']!['rx'],0);expect(groups['auth']!['tx'],0);
    expect(SyncMonitor.cleanupNumbers({}),isEmpty);expect(SyncMonitor.cleanupNumbers(null),isNull);
    expect(SyncMonitor.cleanupNumbers({'snapshot':{...values,'partial':3}}),isNull);
    expect(SyncMonitor.cleanupNumbers({'write':{...values,'rx':1<<54}}),isNull);
    final late=await m.begin('unlock');m.stage('cleanup');final pending=m.finish(late,failed:true,cancelled:false);
    m.clear();await pending;expect(m.rows,isEmpty);
  });

  test('Drive labels list, small commit media, OVB, mutation and private auth separately',(){
    final folder=Uri.https('www.googleapis.com','/drive/v3/files',{'q':'synthetic'});
    final file=Uri.https('www.googleapis.com','/drive/v3/files/synthetic',{'alt':'media'});
    expect(GoogleDriveSync.cleanupRole('GET',folder,1024),'listing');
    expect(GoogleDriveSync.cleanupRole('GET',file,256*1024),'metadata');
    expect(GoogleDriveSync.cleanupRole('GET',file,64*1024*1024),'snapshot');
    expect(GoogleDriveSync.cleanupRole('DELETE',file,1024),'delete');
    expect(GoogleDriveSync.cleanupRole('PATCH',file,1024),'write');
    expect(GoogleDriveSync.cleanupRole('POST',Uri.https('oauth2.googleapis.com','/token'),2048),'auth');
  });

  test('monitor bounds, sanitizes, distinguishes sampled RSS, and clears late readings',()async{
    final m=SyncMonitor(sample:(id,step,stage) async=>step=='end'?{'start':100,'peak':300,'end':180,'phase':'prepare'}:null);
    for(var i=0;i<15;i++){
      final r=await m.begin('untrusted/private');m.stage('download');m.stage('https://example.invalid/private');
      m.transferred('aGVsbG8=',upload:false);m.stage('prepare');m.headOnly();
      await m.finish(r,failed:false,cancelled:false);
    }
    expect(m.rows.length,12);final r=m.rows.first;
    expect([r.trigger,r.down,r.up,r.peakPhase,r.startRss,r.peakRss,r.endRss,r.onlyHead],['manual',5,0,'prepare',100,300,180,true]);
    expect(r.phaseMs.containsKey('https://example.invalid/private'),false);
    final tail=await m.begin('manual');final pending=m.finish(tail,failed:true,cancelled:false);m.clear();await pending;
    expect(m.rows,isEmpty);
  });

  test('pre-write backup reports only its own samples and does not double-count elapsed apply',()async{
    final m=SyncMonitor(sample:(id,step,stage) async=>step=='end'
        ? {'start':8,'peak':30,'end':19,'phase':'apply'}:null);
    final row=await m.begin('manual');
    m.localBackup({'ms':1,'start':1,'peak':2,'end':1});expect(row.backupMs,isNull);
    m.stage('apply');
    m.localBackup({'ms':1,'start':30,'peak':20,'end':10});expect(row.backupMs,isNull);
    m.localBackup({'ms':7,'start':15,'peak':50,'end':22,'unexpected':'ignored'});
    await m.finish(row,failed:true,cancelled:false);
    expect([row.backupMs,row.backupStart,row.backupPeak,row.backupEnd,row.peakPhase,row.peakRss,row.outcome],
        [7,15,50,22,'localBackup',50,'failed']);
    expect(row.phaseMs.containsKey('localBackup'),isFalse);
    final idle=await m.begin('interval');await m.finish(idle,failed:false,cancelled:false);expect(idle.backupMs,isNull);
  });

  test('complete then metadata only; mismatch, pending, invalid version or local edit take the full path',()async{
    const ch=MethodChannel('credpivot/agent');
    final messenger=TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final profile=await Directory.systemTemp.createTemp('credpivot-idle-fixture-');
    addTearDown(()=>profile.delete(recursive:true));
    var fileSerial=0,releasedFiles=0;
    final ciphertextFiles=<String,File>{};
    Future<Map<String,dynamic>> beginFile() async {
      final id='idle-${++fileSerial}';
      final file=await File('${profile.path}/$id.ovb').create();
      ciphertextFiles[id]=file;
      return {'file':{'id':id,'generation':9},'path':file.path,'bytes':0};
    }
    Future<Map<String,dynamic>> fileRequest(Map request) async {
      if(request['type']=='sync_ciphertext_begin'){
        expect(request.containsKey('generation'),false);return beginFile();
      }
      final ticket=request['file'] as Map;
      expect(ticket['generation'],9);
      final id=ticket['id'] as String;
      if(request['type']=='sync_ciphertext_end'){
        final file=ciphertextFiles.remove(id);
        if(file!=null){await file.delete();releasedFiles++;}
        return {'released':true};
      }
      final file=ciphertextFiles[id]!;
      if(request['type']=='sync_ciphertext_write'){
        final output=await file.open(mode:FileMode.append);
        try{expect(await output.length(),request['offset']);await output.writeFrom(base64Decode(request['bytes'] as String));}
        finally{await output.close();}
        return {'written':true};
      }
      final data=await file.readAsBytes();
      if(request['type']=='sync_ciphertext_read'){
        final offset=request['offset'] as int,length=request['length'] as int;
        expect(data.length,request['expected_bytes']);
        return {'bytes':base64Encode(data.sublist(offset,offset+length))};
      }
      return {'file':ticket,'path':file.path,'bytes':data.length,'sha256':sha256.convert(data).toString()};
    }
    final loc='a'*64;
    Map<String,dynamic> head={'revision':'one','mac':'signed-one'};
    String? tag='"v1"';
    var prepared=0,applied=0,blob=0,probe=0,status=0,published=0,settingsSync=0,cleanup=0;
    bool stateMatches=true,pending=false,offline=false;
    final ops=<String>[];
    final cfg={'location':loc,'provider':'custom','root':'https://example.invalid/','automatic':true,'interval_seconds':300};
    final scopes=defaultSyncScopes();(scopes['browser'] as Map)['download']=true;
    bool proofSaved = false;
    var verifiedTag = '';
    Completer<void>? releaseSample;
    var beginSamples = 0;
    SyncMonitor controlledMonitor() => SyncMonitor(sample: (id, step, stage) async {
      if (step == 'begin') {
        beginSamples++;
        await releaseSample?.future;
      }
      return null;
    });
    var ctrl = WebDavSync(monitor: controlledMonitor())..unlocked = true;
    messenger.setMockMethodCallHandler(ch,(c)async{
      if(c.method!='syncMemorySample') ops.add(c.method);
      if(c.method=='beginVaultOperation')return 'unit';
      if(c.method=='endVaultOperation'||c.method=='cancelVaultOperations'||c.method=='syncMemorySample')return null;
      if(c.method=='webdavCancel'||c.method=='googleDriveCancelTransfers')return {};
      if(c.method=='syncHostInfo')return {'sync_host_name':'Test'};
      if(c.method=='webdavSettings')return cfg;
      if(c.method=='webdavRead'){
        if((c.arguments as Map?)?['head_only']==true){
          expect((c.arguments as Map)['compatibility_only'],true,reason:'ordinary read lane can retry maintenance');
          expect((c.arguments as Map)['expected_location'],loc);
          probe++;if(offline)throw PlatformException(code:'sync.errors.network');
          return {'location':loc,'head_only':true,'etag':tag,'head':head};}
        blob++;
        final remote=await beginFile(),data=utf8.encode('OVB1synthetic idle snapshot');
        await File(remote['path'] as String).writeAsBytes(data);
        return {'location':loc,'head':head,'etag':tag,'remote_file':remote['file'],'remote_bytes':data.length};
      }
      if(c.method=='webdavCleanup'){expect((c.arguments as Map)['cleanup_meter'],isA<int>());cleanup++;return {'completed':true};}
      if(c.method=='webdavSyncSettings'){settingsSync++;return {'failed':[]};}
      if(c.method=='webdavPublish'){published++;return {'published':true,'etag':tag};}
      final worker=c.method=='sessionSyncWork';
      if(!worker&&c.method!='agentRequest')throw StateError(c.method);
      final req=worker?(c.arguments as Map)['request'] as Map:jsonDecode(c.arguments as String) as Map;
      final type=req['type'];ops.add(type as String);
      final res=switch(type){
        'status'=>{'unlocked':true,'vault_lock_generation':9},
        'sync_ciphertext_begin' || 'sync_ciphertext_inspect' || 'sync_ciphertext_read' || 'sync_ciphertext_write' || 'sync_ciphertext_end'=>await fileRequest(req),
        'app_settings_get'=>{'settings':{},'path':'${profile.path}/settings.json'},'sync_policy_get'=>{'policy':scopes},
        'sync_status'=>(){status++;return {'connected':true,'location':loc,'known_head':head,'pending_upload':pending,
          'version_check_ready':proofSaved && stateMatches && !pending,
          if(pending)'pending_head':head};}(),
        'sync_prepare'=>(){
          prepared++;
          expect(req['version_token'], tag);
          expect(req.containsKey('remote_ovb'),false);
          expect(ciphertextFiles.containsKey((req['remote_file'] as Map)['id']),true);
          return {'plan_id':'p','conflicts':[]};
        }(),
        'sync_backup_for_plan'=>{'backup_ticket':'test-ticket','backup_required':false},
        'sync_apply' || 'sync_apply_prepared'=>(){
          applied++;
          // Prepare must release the downloaded file; Apply owns only its output ticket.
          expect(ciphertextFiles.keys,[(req['output_file'] as Map)['id']]);
          proofSaved=tag!=null;
          verifiedTag=tag??'';
          return {'verified_idle':proofSaved,'changed':false,'no_upload':true};
        }(),
        'sync_unchanged'=>{'unchanged':proofSaved && stateMatches &&
          req['version_token']==verifiedTag && (req['head'] as Map)['mac']=='signed-one'},
        'sync_acknowledge'=>{'synced':true},
        _=>throw StateError('$type')
      };
      final result={'type':'ok','payload':res};return worker?result:jsonEncode(result);
    });
    addTearDown((){ctrl.dispose();messenger.setMockMethodCallHandler(ch,null);});
    await AgentBridge.request({'type':'status'});await ctrl.refresh();
    ops.clear();
    expect(await ctrl.checkVersionOnly(),VaultVersionVerdict.needsFull);
    expect(ops,isEmpty,reason:'cold baseline never calls a full download or prepares a plan');
    await ctrl.check();expect(ctrl.error,isEmpty);expect([blob,prepared,applied],[1,1,1]);
    final baseSettings=settingsSync, baseCleanup=cleanup;
    // New controller with no Dart session state. Native status supplies persisted readiness.
    ctrl.dispose();
    ctrl = WebDavSync(monitor: controlledMonitor())..unlocked = true;
    await ctrl.check();await ctrl.check();expect(ctrl.error,isEmpty);expect([probe,blob,prepared,applied,published],[2,1,1,1,0]);
    expect(settingsSync,baseSettings+2);expect(baseCleanup,greaterThanOrEqualTo(1));
    expect(cleanup,baseCleanup,reason:'read-only vault probes never run remote backup retention');
    expect(status,greaterThan(2));
    final workBefore=[blob,prepared,applied,published,cleanup,settingsSync,fileSerial,releasedFiles];
    ops.clear();
    final initialSamples = beginSamples;
    int versionRows() => ctrl.monitor.rows.where((row) => row.trigger == 'versionCheck').length;
    final initialRows = versionRows();
    final gate = Completer<void>();
    releaseSample = gate;
    final firstCheck = ctrl.checkVersionOnly();
    try {
      expect(ctrl.busy, isTrue);
      expect(await ctrl.checkVersionOnly(), VaultVersionVerdict.unavailable);
      await ctrl.check();
      expect(beginSamples, initialSamples + 1);
      expect(ops, isEmpty);
    } finally {
      releaseSample = null;
      gate.complete();
    }
    expect(await firstCheck, VaultVersionVerdict.unchanged);
    expect(ctrl.busy, isFalse);
    expect(versionRows(), initialRows + 1);
    expect(ctrl.monitor.rows.first.trigger, 'versionCheck');
    expect(ops, ['webdavRead', 'agentRequest', 'sync_unchanged']);
    stateMatches=false;expect(await ctrl.checkVersionOnly(),VaultVersionVerdict.needsFull);
    stateMatches=true;tag='"v2"';expect(await ctrl.checkVersionOnly(),VaultVersionVerdict.needsFull);
    tag=null;expect(await ctrl.checkVersionOnly(),VaultVersionVerdict.needsFull);
    tag='"v1"';offline=true;expect(await ctrl.checkVersionOnly(),VaultVersionVerdict.unavailable);
    offline=false;ctrl.status['pending_upload']=true;ops.clear();
    expect(await ctrl.checkVersionOnly(),VaultVersionVerdict.needsFull);expect(ops,isEmpty);
    ctrl.status['pending_upload']=false;
    expect([blob,prepared,applied,published,cleanup,settingsSync,fileSerial,releasedFiles],workBefore,
        reason:'standalone never runs pending/ACK/cleanup/independent settings or any vault payload');
    expect(cfg['automatic'],true);
    stateMatches=false;await ctrl.check();expect(prepared,2);
    stateMatches=true;head={'revision':'two','mac':'signed-two'};await ctrl.check();expect(prepared,3);
    tag=null;await ctrl.check();expect(prepared,4);
    pending=true;await ctrl.check();expect(published,1);expect(prepared,4);
    expect(ctrl.error,isEmpty);
    expect(ciphertextFiles,isEmpty);expect(releasedFiles,fileSerial);
  });

  for (final fullSync in [false, true]) {
    for (final relock in [false, true]) {
      final mode = fullSync ? 'full sync' : 'version check';
      final transition = relock ? 'lock and unlock' : 'connection change';
      testWidgets('$mode cancels after $transition during the initial sample', (tester) async {
        const channel = MethodChannel('credpivot/agent');
        final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        final gate = Completer<void>();
        final sampling = Completer<void>();
        final monitor = SyncMonitor(sample: (id, step, stage) async {
          if (step == 'begin') {
            sampling.complete();
            await gate.future;
          }
          return null;
        });
        final ctrl = WebDavSync(monitor: monitor)..unlocked = true;
        var location = 'a' * 64;
        final operations = <String>[];
        final cancellations = <String>[];
        final requests = <String>[];
        messenger.setMockMethodCallHandler(channel, (call) async {
          requests.add(call.method);
          switch (call.method) {
            case 'agentRequest':
              final request = jsonDecode(call.arguments as String) as Map;
              final payload = switch (request['type']) {
                'status' => {'unlocked': true, 'vault_lock_generation': 9},
                'app_settings_get' => {'settings': {}},
                'sync_policy_get' => {'policy': defaultSyncScopes()},
                'sync_status' => {
                  'location': location, 'connected': true, 'version_check_ready': true,
                },
                _ => throw StateError("Unexpected request: ${request['type']}"),
              };
              return jsonEncode({'type': 'ok', 'payload': payload});
            case 'webdavSettings':
              return {'location': location, 'provider': 'custom', 'root': 'https://example.invalid/'};
            case 'syncHostInfo':
              return {'sync_host_name': 'Test'};
            case 'webdavCancel':
            case 'googleDriveCancelTransfers':
              cancellations.add(call.method);
              return {};
            default:
              operations.add(call.method);
              throw StateError('Unexpected operation: ${call.method}');
          }
        });
        addTearDown(() {
          ctrl.dispose();
          messenger.setMockMethodCallHandler(channel, null);
        });
        await AgentBridge.request({'type': 'status'});
        await ctrl.refresh();
        expect(ctrl.connected, isTrue);

        final pending = fullSync ? ctrl.check() : () async {
          expect(await ctrl.checkVersionOnly(), VaultVersionVerdict.unavailable);
        }();
        try {
          await sampling.future;
          if (relock) {
            ctrl.setUnlocked(false);
            ctrl.setUnlocked(true);
            await tester.pump();
          } else {
            location = 'b' * 64;
          }
          await ctrl.refresh();
          expect(ctrl.connected, isTrue);
        } finally {
          gate.complete();
        }
        final requestsBeforeRelease = List<String>.of(requests);
        await pending;
        expect(operations, isEmpty);
        expect(requests, requestsBeforeRelease, reason: 'invalidated work must not resume even metadata reads');
        expect(cancellations, unorderedEquals(relock
            ? ['webdavCancel', if (Platform.isMacOS) 'googleDriveCancelTransfers']
            : <String>[]));
        expect(ctrl.busy, isFalse);
        expect(ctrl.progress, isEmpty);
        expect(ctrl.versionCheckResult, isEmpty);
      });
    }
  }
}
