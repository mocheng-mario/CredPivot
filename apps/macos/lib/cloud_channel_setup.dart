import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'agent_bridge.dart';
import 'app_ui.dart';
import 'cloud_channel_transport.dart';
import 'cloud_revision_sync.dart';
import 'onedrive_backups.dart';
import 'touch_id_gate.dart';

String _privateTransferTicket() {
  final rng=Random.secure(), bytes=List.generate(16,(_)=>rng.nextInt(256));bytes[6]=(bytes[6]&15)|64;bytes[8]=(bytes[8]&63)|128;
  final h=bytes.map((v)=>v.toRadixString(16).padLeft(2,'0')).join();
  return '${h.substring(0,8)}-${h.substring(8,12)}-${h.substring(12,16)}-${h.substring(16,20)}-${h.substring(20)}';
}
const cloudDropId = String.fromEnvironment('CREDPIVOT_DROPBOX_APP_KEY');
const cloudDriveId = String.fromEnvironment('CREDPIVOT_ONEDRIVE_CLIENT_ID');
Future<Map<String, dynamic>> _status() async =>
    AgentBridge.payloadOf(await AgentBridge.request({'type': 'status'}));
String? _context(Map s, bool fresh) => fresh
    ? s['vault_exists'] == false && s['unlocked'] == false
        ? 'new-device'
        : null
    : s['unlocked'] == true && s['vault_id'] is String
        ? s['vault_id'] as String
        : null;
String _error(Object e) => e is AgentException && e.message=='sync.cloud.staging' ? cloudReason('staging') :
    e is PlatformException && e.code.startsWith('sync.errors.cloudKeychain') ? tr(e.code) : e is AgentException &&
        e.code == 'ovb_rehearsal' &&
        e.message.startsWith('vaultTransfer.rehearse')
    ? tr(e.message)
    : cloudReason(e is AgentException &&
            (e.code == 'locked' || e.code == 'rehearsal_cancelled')
        ? 'cancelled'
        : e is CloudProblem
            ? e.code
            : e is PlatformException
                ? e.code
                : 'network');
Future<bool> _browser(Uri u) async =>
    await cloudPlatform.invokeMethod<bool>('openHttpsUrl', u.toString()) ==
    true;

/// Browser round-trip can legitimately lock Android. Retain only a short-lived, one-use
/// in-memory OAuth grant for the original vault (or empty device). Never exempt locking.
final class _Grant {
  _Grant(this.c, this.id, this.v, this.tokens);
  final RemoteChannel c;
  final String id, v;
  final CloudTokens tokens;
  final expires = DateTime.now().add(const Duration(minutes: 3));
  static _Grant? last;
  static CloudWire? active;
  static Timer? expiry;
  static void keep(_Grant g) {
    expiry?.cancel();
    last = g;
    expiry = Timer(const Duration(minutes: 3), () {
      if (identical(last, g)) last = null;
    });
  }

  static void clear() {
    active?.close();
    active = null;
    last = null;
    expiry?.cancel();
  }
}

Future<CloudTokens> _login(PublicClient o, String v) async {
  final saved = _Grant.last;
  if (saved != null &&
      saved.c == o.channel &&
      saved.id == o.id &&
      saved.v == v &&
      saved.expires.isAfter(DateTime.now())) return saved.tokens;
  _Grant.clear();
  final w = CloudWire();
  _Grant.active = w;
  try {
    final tok = await o.authorize(w, _browser);
    if (!identical(_Grant.active, w)) cloudFail('cancelled');
    _Grant.keep(_Grant(o.channel, o.id, v, tok));
    return tok;
  } finally {
    if (identical(_Grant.active, w)) _Grant.active = null;
    w.close();
  }
}

Future<bool> cloudCredentialEntryReady(BuildContext context) async {
  if (!Platform.isMacOS) return true;
  bool ready=false;
  try {ready=await cloudPlatform.invokeMethod<bool>('cloudCredentialSigningReady')==true;} catch (_) {}
  if (ready) return true;
  if(context.mounted) await showDialog<void>(context:context,builder:(ctx)=>AlertDialog(
    content:Text(tr('sync.errors.cloudKeychainSigning')),actions:[TextButton(onPressed:()=>Navigator.pop(ctx),child:const LText('common.close'))]));
  return false;
}
Future<Map<String, dynamic>?> revisionConfiguration(
    BuildContext parent, RemoteChannel c, Map current,
    {required bool bootstrap}) async {
  if(c==RemoteChannel.dropbox && (!await cloudCredentialEntryReady(parent) || !parent.mounted))return null;
  final bound = !bootstrap && current['channel'] == c.name;
  final ctrl = TextEditingController(
      text: bound
          ? (current['app'] as String)
          : c == RemoteChannel.dropbox
              ? cloudDropId
              : '');
  bool busy = false, closing = false;
  String error = '';
  ModalRoute? route;
  try {
    return await showDialog<Map<String, dynamic>>(
        context: parent,
        barrierDismissible: false,
        builder: (ctx) {
          route ??= ModalRoute.of(ctx);
          return StatefulBuilder(
              builder: (ctx, update) => AlertDialog(
                      title: Text(c == RemoteChannel.dropbox
                          ? 'Dropbox · App Folder'
                          : 'CloudKit · iCloud 私有数据库'),
                      content: SingleChildScrollView(
                          child:
                              Column(mainAxisSize: MainAxisSize.min, children: [
                        Text(c == RemoteChannel.dropbox
                            ? '使用 Dropbox 的 App Folder 类型公开应用。只输入 App Key；密码在系统浏览器中输入。若返回时已锁库，请解锁后再次打开此渠道，可继续刚才的授权。'
                            : '只有已签名并具备所选私有容器的 macOS 构建能访问。默认构建不会启用 iCloud；无需输入 Apple 密码。'),
                        TextField(
                            controller: ctrl,
                            enabled: !busy && !bound,
                            decoration: InputDecoration(
                                labelText: c == RemoteChannel.dropbox
                                    ? '公开 App Key'
                                    : 'iCloud 容器 ID（仅一个时可留空）')),
                        if (error.isNotEmpty) Text(error),
                      ])),
                      actions: [
                        TextButton(
                            onPressed: busy && c != RemoteChannel.dropbox
                                ? null
                                : () {
                                    closing = true;
                                    _Grant.clear();
                                    Navigator.pop(ctx);
                                  },
                            child: const LText('common.cancel')),
                        FilledButton(
                            onPressed: busy
                                ? null
                                : () async {
                                    update(() {
                                      busy = true;
                                      error = '';
                                    });
                                    try {
                                      final begin = await _status(),
                                          v = _context(begin, bootstrap);
                                      if (v == null) cloudFail('cancelled');
                                      String app = ctrl.text.trim(), owner;
                                      CloudTokens? tokens;
                                      if (c == RemoteChannel.dropbox) {
                                        final oauth = PublicClient(c, app);
                                        tokens = await _login(oauth, v);
                                        if (!ctx.mounted ||
                                            _context(await _status(),
                                                    bootstrap) !=
                                                v) cloudFail('cancelled');
                                        final w = CloudWire();
                                        try {
                                          owner = await DropboxStore(
                                                  w, tokens.access)
                                              .owner();
                                        } finally {
                                          w.close();
                                        }
                                      } else {
                                        if (!Platform.isMacOS)
                                          cloudFail('capability');
                                        final choices = await cloudPlatform
                                                .invokeListMethod<String>(
                                                    'cloudKitContainers') ??
                                            [];
                                        if (app.isEmpty && choices.length == 1)
                                          app = choices.single;
                                        if (!choices.contains(app))
                                          cloudFail('capability');
                                        owner = await cloudPlatform
                                                .invokeMethod<String>(
                                                    'cloudKitIdentity', {
                                              'app': app,
                                              'bootstrap': bootstrap,
                                              'generation':
                                                  begin['vault_lock_generation']
                                            }) ??
                                            '';
                                      }
                                      final m = RevisionCloud.metadata({
                                        'channel': c.name,
                                        'app': app,
                                        'owner': owner
                                      });
                                      if (bound &&
                                          current['location'] != m['location'])
                                        cloudFail('identity');
                                      if (!ctx.mounted ||
                                          _context(
                                                  await _status(), bootstrap) !=
                                              v) cloudFail('cancelled');
                                      if (!bootstrap &&
                                          (!ctx.mounted ||
                                              !await requireTouchId(ctx,
                                                  reason:
                                                      'sync.auth.configure')))
                                        return;
                                      if (!ctx.mounted ||
                                          _context(
                                                  await _status(), bootstrap) !=
                                              v) cloudFail('cancelled');
                                      if (ctx.mounted && !closing) {
                                        _Grant.clear();
                                        Navigator.pop(ctx, {
                                          ...RevisionCloud.present(m),
                                          if (tokens != null)
                                            'cloud_session': tokens
                                        });
                                      }
                                    } catch (e) {
                                      if (ctx.mounted)
                                        update(() => error = _error(e));
                                    } finally {
                                      if (ctx.mounted)
                                        update(() => busy = false);
                                    }
                                  },
                            child: Text(busy ? '验证中…' : '验证账户并继续'))
                      ]));
        });
  } finally {
    await route?.completed;
    ctrl.dispose();
  }
}

/// Saves ciphertext only. On a cold device the user then uses the normal OVB restore
/// screen, which validates the vault password or recovery key locally before activation.
Future<void> oneDriveBackupPage(BuildContext context,
    {required bool fresh}) async {
  await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _BackupDialog(fresh: fresh));
}

class _BackupDialog extends StatefulWidget {
  const _BackupDialog({required this.fresh});
  final bool fresh;
  @override
  State<_BackupDialog> createState() => _BackupState();
}

class _BackupState extends State<_BackupDialog> with WidgetsBindingObserver {
  final id = TextEditingController(text: cloudDriveId);
  CloudWire? w;
  OneDriveBackups? store;
  List<DriveBackup> files = [];
  String notice = '', label = '';
  bool busy = false, closing = false;
  TextEditingController? backupPassword;
  String? vault;
  int? epoch;
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    w?.close();
    id.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState s) {
    if (s == AppLifecycleState.hidden ||
        s == AppLifecycleState.paused ||
        s == AppLifecycleState.detached) {
      backupPassword?.clear();
      w?.close();
      w = null;
      store = null;
      files = [];
      if (mounted) setState(() {});
    }
  }

  Future<void> gate() async {
    final a = await _status();
    if (closing ||
        !mounted ||
        vault == null ||
        vault != _context(a, widget.fresh) ||
        a['vault_lock_generation'] != epoch) cloudFail('cancelled');
  }

  Future<void> act(Future<void> Function() f) async {
    if (busy) return;
    setState(() {
      busy = true;
      notice = '';
    });
    try {
      await f();
    } catch (e) {
      if (mounted) setState(() => notice = _error(e));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> connect() async {
    final a = await _status(), v = _context(a, widget.fresh);
    if (v == null) cloudFail('cancelled');
    final o = PublicClient(RemoteChannel.onedrive, id.text.trim());
    final t = await _login(o, v);
    if (closing || !mounted || _context(await _status(), widget.fresh) != v)
      cloudFail('cancelled');
    final next = await _status();
    vault = v;
    epoch = next['vault_lock_generation'] as int?;
    await gate();
    w?.close();
    w = CloudWire();
    final drive = OneDriveBackups(w!, t.access);
    await drive.connect();
    await gate();
    final list = await drive.list();
    await gate();
    _Grant.clear();
    store = drive;
    files = list;
    label = '仅应用专属目录 · ${drive.drive}';
  }

  Future<void> upload() async {
    var drive = store;
    if (widget.fresh || drive == null) return;
    await gate();
    if (!mounted || !await requireTouchId(context, reason: 'sync.auth.apply'))
      return;
    final path = Platform.isAndroid
        ? await AgentBridge.pickAndroidRehearsalInput(maxCloudBlob)
        : await AgentBridge.pickOpenFile();
    if (path == null) return;
    try {
      await gate();
      if (!mounted) return;
      final pass = TextEditingController();
      backupPassword = pass;
      ModalRoute? r;
      String? entered;
      try {
        entered = await showDialog<String>(
            context: context,
            builder: (ctx) {
              r ??= ModalRoute.of(ctx);
              return AlertDialog(
                  title: const Text('验证要备份的 OVB'),
                  content: TextField(
                      controller: pass,
                      obscureText: true,
                      autocorrect: false,
                      enableSuggestions: false,
                      decoration:
                          const InputDecoration(labelText: '文件主密码（只在本机验证）')),
                  actions: [
                    TextButton(
                        onPressed: () => Navigator.pop(ctx),
                        child: const LText('common.cancel')),
                    FilledButton(
                        onPressed: () => Navigator.pop(ctx, pass.text),
                        child: const Text('验证并新增云备份'))
                  ]);
            });
      } finally {
        await r?.completed;
        backupPassword = null;
        pass.clear();
        pass.dispose();
      }
      if (entered == null || entered.isEmpty) return;
      await gate();
      final verified = AgentBridge.payloadOf(await AgentBridge.request({
        'type': 'vault_rehearse_ovb',
        'ovb_path': path,
        'vault_lock_generation': epoch,
        'credential': {'master_password': entered},
        'backup_bytes': true
      }));
      entered = null;
      await gate();
      final raw = verified['verified_ovb'];
      if (verified['restored'] != true ||
          verified['method'] != 'master_password' ||
          raw is! String ||
          raw.length > ((maxCloudBlob + 2) ~/ 3) * 4) cloudFail('integrity');
      final bytes = base64Decode(raw);
      OneDriveBackups.checkOvb(bytes);
      // A system picker can suspend Android without changing the vault generation.
      // Abandon the old connection; re-open only under the same live vault AND App Folder identity.
      if (drive.wire.closed) {
        await gate();
        final prev = drive;
        w = CloudWire();
        final next = OneDriveBackups(w!, prev.token);
        await next.connect();
        await gate();
        if (next.folder != prev.folder || next.drive != prev.drive)
          cloudFail('identity');
        drive = next;
        store = drive;
      }
      final item = await drive.upload(bytes, gate);
      files = await drive.list();
      await gate();
      notice = '已在 OneDrive 回读并验证：' + item.name;
    } finally {
      if (Platform.isAndroid) await AgentBridge.releaseRehearsalInput(path);
    }
  }

  Future<void> save(DriveBackup item) async {
    final drive = store;
    if (drive == null) return;
    await gate();
    final data = await drive.download(item);
    await gate();
    if (Platform.isAndroid) {
      // Know the release ticket before begin: lock/cancellation may discard a successful native reply.
      final id=_privateTransferTicket();
      try {
        final stage=AgentBridge.payloadOf(await AgentBridge.request({'type':'cloud_stage_begin','id':id,'generation':epoch,'empty':widget.fresh}));
        if(stage['id']!=id || stage['path'] is! String)cloudFail('staging');
        final file=File(stage['path'] as String);
        await file.writeAsBytes(data, flush: true);
        await gate();
        final v = await cloudPlatform.invokeMethod<String>(
            'androidExportDocument', {'path': file.path, 'name': item.name});
        if (v == null) return;
      } finally {
        // This native release is allowed after lock and accepts no caller-selected path.
        await cloudPlatform.invokeMethod<void>('endCloudTransfer',id);
      }
    } else {
      final dest = await AgentBridge.pickSaveFile(item.name);
      if (dest == null) return;
      await gate();
      final file = File(
          dest); // Never replace a user file, even one selected through the save dialog.
      try {
        await file.create(exclusive: true);
      } on FileSystemException {
        cloudFail('conflict');
      }
      try {
        await file.writeAsBytes(data, flush: true);
      } catch (_) {
        await file.delete();
        rethrow;
      }
    }
    notice = '已保存经 SHA-256 核对的加密 OVB。使用「从 OVB 恢复」并输入文件主密码或恢复密钥，才算完成恢复。';
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
          title: const Text('OneDrive Personal · 加密备份（不是同步）'),
          content: SizedBox(
              width: 510,
              child: SingleChildScrollView(
                  child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                    const Text(
                        '只新增、下载加密 OVB，不合并或覆盖。Microsoft 首次访问可能自动创建应用专用文件夹。登录只在系统浏览器进行，返回后如已锁库，请解锁并重新打开。'),
                    TextField(
                        controller: id,
                        enabled: !busy && store == null,
                        decoration: const InputDecoration(
                            labelText: 'Microsoft 公开客户端 ID')),
                    if (label.isNotEmpty) Text(label),
                    for (final f in files)
                      ListTile(
                          title: Text('OVB · ${f.digest.substring(0, 12)}…'),
                          subtitle: Text(
                              '${(f.size / 1024 / 1024).toStringAsFixed(2)} MiB' +
                                  (f.modified == null
                                      ? ''
                                      : ' · 云文件时间 ${f.modified!.toLocal().toString().split(".").first}')),
                          trailing: const Icon(Icons.download),
                          onTap: busy ? null : () => act(() => save(f))),
                    if (notice.isNotEmpty) SelectableText(notice),
                    if (busy) const LinearProgressIndicator()
                  ]))),
          actions: [
            TextButton(
                onPressed: busy && store != null
                    ? null
                    : () {
                        closing = true;
                        _Grant.clear();
                        Navigator.pop(context);
                      },
                child: const LText('common.close')),
            if (store == null)
              FilledButton(
                  onPressed: busy ? null : () => act(connect),
                  child: const Text('授权并查看备份'))
            else if (!widget.fresh)
              FilledButton(
                  onPressed: busy ? null : () => act(upload),
                  child: const Text('选择已导出的 OVB 并备份'))
          ]);
}
