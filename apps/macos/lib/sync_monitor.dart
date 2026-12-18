import 'dart:async';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'app_ui.dart';
import 'memory_format.dart';

typedef SyncSampler = Future<Map?> Function(int id, String step, String? stage);

/// Sub-second values stay in milliseconds. Longer monitor times use seconds or minutes.
String formatSyncDuration(int milliseconds) {
  final ms = milliseconds < 0 ? 0 : milliseconds;
  if (ms < 1000) return '$ms ms';
  final seconds = ms ~/ 1000;
  final tenths = (ms % 1000) ~/ 100;
  final minutes = seconds ~/ 60;
  if (minutes == 0) return tenths == 0 ? '$seconds 秒' : '$seconds.$tenths 秒';
  final hours = minutes ~/ 60;
  final minute = minutes % 60;
  final second = seconds % 60;
  if (hours == 0) return second == 0 ? '$minutes 分' : '$minutes 分 $second 秒';
  if (minute == 0 && second == 0) return '$hours 小时';
  if (second == 0) return '$hours 小时 $minute 分';
  return '$hours 小时 $minute 分 $second 秒';
}

/// No file, network, identity or user strings. Durations and transfer counts are per run;
/// RSS is a sample of the entire process, not bytes owned by the indicated stage.
class SyncRun {
  SyncRun(this.id, this.trigger, this.epoch);
  final int id, epoch;
  final String trigger;
  final watch = Stopwatch()..start();
  String phase='status', outcome='done', peakPhase='status';
  int down=0, up=0, startRss=0, peakRss=0, endRss=0, _at=0;
  bool onlyHead=false;
  Map<String,Map<String,int>>? cleanupHttp;

  int? backupMs;
  int backupStart=0, backupPeak=0, backupEnd=0;
  final phaseMs=<String,int>{};
  int get elapsed => watch.elapsedMilliseconds;
  Map<String,int>? network;
  void enter(String next) {
    final now=elapsed;
    phaseMs[phase]=(phaseMs[phase] ?? 0) + now - _at;
    _at=now; phase=next;
  }
}
class SyncMonitor extends ChangeNotifier {
  SyncMonitor({SyncSampler? sample}):_sample=sample??_native;
  static const allowedStages={'status','probe','download','prepare','prewrite','apply','publish','ack','cleanup','settings'};
  static const triggers={'manual','interval','local','unlock','foreground','action','versionCheck','prewriteAction'};
  static const capacity=12;
  static const _channel=MethodChannel('credpivot/agent');
  static Future<Map?> _native(int id,String step,String? stage) async => Platform.isMacOS
      ? _channel.invokeMethod<Map>('syncMemorySample',{'id':id,'step':step,if(stage!=null)'stage':stage}) : null;
  final SyncSampler _sample;
  int _seq=0,_epoch=0;
  SyncRun? _current;
  final _rows=<SyncRun>[];
  List<SyncRun> get rows=>List.unmodifiable(_rows);
  Future<Map?> _call(int id,String step,[String? stage]) async {
    try { return await _sample(id,step,stage); } catch (_) { return null; }
  }
  Future<SyncRun> begin(String trigger) async {
    final row=SyncRun(++_seq,triggers.contains(trigger)?trigger:'manual',_epoch);
    _current=row; await _call(row.id,'begin'); return row;
  }
  void stage(String next) {
    final row=_current; if(row==null||!allowedStages.contains(next)||next==row.phase)return;
    row.enter(next); unawaited(_call(row.id,'stage',next));
  }
  int? get cleanupMeter => _current?.phase=='cleanup' ? _current?.id : null;

  // Reconstruct only six fixed bucket names and bounded integers. Never retain the
  // platform result map, unknown keys, free text, URLs, bytes or provider identifiers.
  static const cleanupRoles=['listing','metadata','snapshot','delete','write','auth'];
  static const cleanupFields=['count','missing','partial','wait_us','body_us','rx','tx'];
  static Map<String,Map<String,int>>? cleanupNumbers(Object? value) {
    if(value is! Map) return null;
    final clean=<String,Map<String,int>>{};
    for(final role in cleanupRoles){
      final row=value[role];
      if(row is! Map) continue;
      final numbers=<String,int>{};
      for(final field in cleanupFields){
        final n=row[field]; if(n is! int||n<0||n>0xfffffffffffff) break;
        numbers[field]=n;
      }
      if(numbers.length!=cleanupFields.length || numbers['count']==0 ||
         numbers['missing']!>numbers['count']! || numbers['partial']!>numbers['count']!) continue;
      if(role=='auth'){numbers['rx']=0;numbers['tx']=0;}
      clean[role]=Map.unmodifiable(numbers);
    }
    return clean.isEmpty&&value.isNotEmpty ? null : Map.unmodifiable(clean);
  }
  /// One run's HTTP totals. Unknown keys are dropped; a count of zero is not a measurement.
  static Map<String,int>? networkNumbers(Object? value) {
    if(value is! Map) return null;
    final numbers=<String,int>{};
    for(final field in cleanupFields){
      final n=value[field]; if(n is! int||n<0||n>0xfffffffffffff) return null;
      numbers[field]=n;
    }
    if(numbers['count']==0 || numbers['missing']!>numbers['count']! || numbers['partial']!>numbers['count']!) return null;
    return Map.unmodifiable(numbers);
  }
  void headOnly(){_current?.onlyHead=true;}
  // Only four integers from the native backup/verification path, never its surrounding payload.
  void localBackup(Object? value) {
    final row=_current;
    if(row==null || value is! Map || (row.phase!='apply' && row.phase!='prewrite'))return;
    int? number(String field) {
      final n=value[field];return n is int && n>=0 ? n : null;
    }
    final ms=number('ms'), first=number('start'), peak=number('peak'), end=number('end');
    if(ms==null || first==null || peak==null || end==null || peak<first || peak<end)return;
    row.backupMs=ms; row.backupStart=first; row.backupPeak=peak; row.backupEnd=end;
  }
  // Size of the OVB carrier at the application boundary, not HTTP bytes/successful PUTs.
  void transferred(String encoded,{required bool upload}) {
    final row=_current; if(row==null||encoded.isEmpty||encoded.length%4!=0)return;
    final size=encoded.length~/4*3-(encoded.endsWith('==')?2:encoded.endsWith('=')?1:0);
    transferredBytes(size, upload: upload);
  }
  void transferredBytes(int size,{required bool upload}) {
    final row=_current; if(row==null||size<0)return;
    if(upload){row.up+=size;}else{row.down+=size;}
  }
  Future<void> finish(SyncRun row,{required bool failed,required bool cancelled}) async {
    if(_current!=row)return;
    _current=null; row.enter(row.phase); row.watch.stop();
    row.outcome=cancelled?'cancelled':failed?'failed':'done';
    final r=await _call(row.id,'end');
    if(row.epoch!=_epoch)return;
    if(row.phaseMs.containsKey('cleanup'))row.cleanupHttp=cleanupNumbers(r?['cleanup_http']);
    row.network=networkNumbers(r?['network_http']);
    row.startRss=(r?['start'] as num?)?.toInt()??0;row.peakRss=(r?['peak'] as num?)?.toInt()??0;
    row.endRss=(r?['end'] as num?)?.toInt()??0;
    if(allowedStages.contains(r?['phase']))row.peakPhase=r!['phase'] as String;
    if(row.backupPeak>0 && row.backupPeak>=row.peakRss){
      row.peakRss=row.backupPeak;row.peakPhase='localBackup';
    }
    _rows.add(row);_rows.sort((a,b)=>b.id.compareTo(a.id));
    if(_rows.length>capacity)_rows.removeRange(capacity,_rows.length);
    notifyListeners();
  }
  void clear({bool notify=true}) {
    _epoch++; final row=_current; _current=null;
    if(row!=null)unawaited(_call(row.id,'end'));
    _rows.clear(); if(notify)notifyListeners();
  }
}
class SyncMonitorPanel extends StatelessWidget {
  const SyncMonitorPanel(this.monitor,{super.key});
  final SyncMonitor monitor;
  static String _size(int n)=>n==0?'0 B':formatResidentMemory(n);
  static String _duration(int us)=>formatSyncDuration(us~/1000);
  String _networkLine(Map<String,int> n) {
    final incomplete=n['partial']==0 ? '' : ' · ${tr('sync.monitor.cleanupPartial',args:{'n':n['partial']})}';
    final missing=n['missing']==0 ? '' : ' · ${tr('sync.monitor.cleanupNoHeader',args:{'n':n['missing']})}';
    return '${tr('sync.monitor.network',args:{'n':n['count'],'wait':formatSyncDuration(n['wait_us']!~/1000),'body':formatSyncDuration(n['body_us']!~/1000)})}$incomplete$missing';
  }
  static String _cleanupLine(Map<String,int> n,{bool auth=false}) {
    final amounts=auth ? '' : ' · ↓ ${_size(n['rx']!)} ↑ ${_size(n['tx']!)}';
    final incomplete=n['partial']==0 ? '' : ' · ${tr('sync.monitor.cleanupPartial',args:{'n':n['partial']})}';
    final missing=n['missing']==0 ? '' : ' · ${tr('sync.monitor.cleanupNoHeader',args:{'n':n['missing']})}';
    return '${tr('sync.monitor.cleanupTimes',args:{'n':n['count'],'wait':_duration(n['wait_us']!),'body':_duration(n['body_us']!)})}$amounts$incomplete$missing';
  }
  Widget _cleanupPanel(Map<String,Map<String,int>> groups) {
    if(groups.isEmpty)return const LText('sync.monitor.cleanupNoHTTP');
    final total={for(final k in SyncMonitor.cleanupFields) k:groups.values.fold<int>(0,(sum,row)=>sum+row[k]!)};
    return ExpansionTile(tilePadding:EdgeInsets.zero, dense:true, title:const LText('sync.monitor.cleanupDetail'),
      subtitle:Text(_cleanupLine(total)), children:[
        for(final entry in groups.entries)
          Align(alignment:AlignmentDirectional.centerStart,child:Text(
            "${tr('sync.monitor.cleanupRole.${entry.key}')} · ${_cleanupLine(entry.value,auth:entry.key=='auth')}")),
        const Align(alignment:AlignmentDirectional.centerStart,child:LText('sync.monitor.cleanupTimingHelp')),
      ]);
  }
  String _backupLine(SyncRun row) {
    if(row.backupMs==null)return '';
    final memory=row.backupPeak==0?'':' · RSS: ${formatResidentMemory(row.backupStart)} / ${formatResidentMemory(row.backupPeak)} / ${formatResidentMemory(row.backupEnd)}';
    return '\n${tr('sync.monitor.localBackup')}: ${formatSyncDuration(row.backupMs!)}$memory';
  }
  @override Widget build(BuildContext context)=>Card(child:ExpansionTile(
    key:const PageStorageKey('local-sync-monitor'),leading:const Icon(Icons.speed),
    title:const LText('sync.monitor.title'),childrenPadding:const EdgeInsets.fromLTRB(16,0,16,12),
    children:[const LText('sync.monitor.help'), ListenableBuilder(listenable:monitor,builder:(context,_)=>Column(
      crossAxisAlignment:CrossAxisAlignment.start,children:[
        if(monitor.rows.isEmpty)const Padding(padding:EdgeInsets.symmetric(vertical:8),child:LText('sync.monitor.empty')),
        for(final row in monitor.rows)Padding(padding:const EdgeInsets.symmetric(vertical:6),child:Column(
          crossAxisAlignment:CrossAxisAlignment.start,children:[Text(
          '${tr('sync.monitor.${row.trigger}')} · ${tr('sync.monitor.${row.outcome}')} · ${formatSyncDuration(row.elapsed)}'
          '${row.onlyHead?' · ${tr('sync.monitor.probe')}':''}\n'
          '${tr('sync.monitor.rss')}: ${formatResidentMemory(row.startRss)} / ${formatResidentMemory(row.peakRss)} / ${formatResidentMemory(row.endRss)}'
          '${row.peakRss>0?' (${tr('sync.monitor.${row.peakPhase}')})':''}\n'
          'OVB ↓ ${_size(row.down)}  ↑ ${_size(row.up)} · ${row.phaseMs.entries.map((v)=>'${tr('sync.monitor.${v.key}')} ${formatSyncDuration(v.value)}').join(' / ')}${_backupLine(row)}'),
          if(row.network case final net?) Text(_networkLine(net)),
          if(row.cleanupHttp case final detail?) _cleanupPanel(detail),
        ])),
        if(monitor.rows.isNotEmpty)TextButton(onPressed:monitor.clear,child:const LText('sync.monitor.clear')),
      ]))]));
}
