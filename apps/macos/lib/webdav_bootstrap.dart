import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'agent_bridge.dart';
import 'sync_ciphertext.dart';
import 'app_ui.dart';
import 'android_webdav.dart';
import 'google_drive_sync.dart';
import 'aws_s3_sync.dart';
import 'cloud_revision_sync.dart';
import 'webdav_sync.dart';

enum WebDavBootstrapOutcome { opened, createNew }

Future<WebDavBootstrapOutcome?> openWebDavBootstrap(BuildContext context, {
  required ValueChanged<Map<String, dynamic>?> onCreateTemplate, AwsS3Sync? aws,
}) async {
  final values = await WebDavSyncPage.configurationDraft(context, bootstrap: true);
  if (values == null) return null;
  try {
    if (!context.mounted) return null;
    return await showDialog<WebDavBootstrapOutcome>(context: context, barrierDismissible: false,
      builder: (_) => _BootstrapDialog(draft: values, onCreateTemplate: onCreateTemplate,aws:aws??AwsS3Sync.instance));
  } finally { values['password'] = ''; values.remove('drive_connection'); values.remove('s3_credentials');values.remove('cloud_session'); }
}

class _BootstrapDialog extends StatefulWidget {
  const _BootstrapDialog({required this.draft, required this.onCreateTemplate,required this.aws});
  final AwsS3Sync aws;
  final Map<String, dynamic> draft;
  final ValueChanged<Map<String, dynamic>?> onCreateTemplate;
  @override
  State<_BootstrapDialog> createState() => _BootstrapDialogState();
}

class _BootstrapDialogState extends State<_BootstrapDialog> with WidgetsBindingObserver {
  static const channel = MethodChannel('credpivot/agent');
  final master = TextEditingController(), host = TextEditingController();
  Map<String, dynamic> remote = {}, preview = {};
  String error = '', warning = '', progress = '';
  bool busy = false, opening = false, opened = false, connected = false, cancelling = false;
  Map<String, dynamic>? template;
  Map<String, dynamic> templateChanges = {};
  bool useTemplate = false;
  String templateWarning = '';
  int generation = 0;
  String? restoredPath,restoredId;
  int? activatedGeneration;
  bool get revision=>draft['provider']==revisionProvider;
  bool get aws=>draft['provider']==awsS3Provider||revision;
  Map<String, dynamic> get draft => widget.draft;

  Future<Map<String, dynamic>> native(String method, [Map<String, dynamic>? args]) async {
    if(aws) {
      if(method=='webdavCancel'){widget.aws.cancel();RevisionCloud.instance.cancel();return {};}
      if(method=='webdavBootstrapTemplate')return {};
      if(method!='webdavBootstrapRead'&&method!='s3BootstrapSave')throw StateError('Unsupported restore operation');
      if(revision)return RevisionCloud.instance.invoke(method,{},args);
      return widget.aws.invoke(method,{},args);
    }
    if (draft['provider'] == googleDriveProvider) {
      final drive = GoogleDriveSync.instance;
      if (method == 'webdavCancel') {
        drive.cancel();
        return {};
      }
      return drive.invoke(method, {}, args);
    }
    if (Platform.isAndroid) return AndroidWebDav.instance.invoke(method, args);
    return Map<String, dynamic>.from(await channel.invokeMethod<Map>(method, args) ?? {});
  }
  Future<Map<String, dynamic>> agent(Map<String, dynamic> args) async => AgentBridge.payloadOf(await AgentBridge.request(args));

  String message(Object problem) {
    final reason = problem is AgentException ? (problem.isSyncSchemaMismatch
      ? AgentBridge.friendlyMessage(problem) : tr(problem.message.replaceFirst('invalid format: ', ''))) :
      problem is PlatformException ? problem.message ?? tr(problem.code) : tr('sync.errors.operation');
    final details = problem is AgentException ? problem.details : null;
    final record = details?['record'];
    if (record is! Map) return reason;
    final label = [record['title'], record['account']].whereType<String>().where((v) => v.trim().isNotEmpty).join(' · ');
    return tr('sync.bootstrap.recordError', args: {'record': label.isEmpty ? record['id']?.toString() ?? '' : label, 'reason': reason});
  }

  @override
  void initState() { super.initState(); WidgetsBinding.instance.addObserver(this); load(); }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if(!aws||(opened&&!opening)||!mounted||!(state==AppLifecycleState.paused||state==AppLifecycleState.hidden||state==AppLifecycleState.detached))return;
    ++generation;widget.aws.cancel();RevisionCloud.instance.cancel();draft.remove('cloud_session');draft.remove('s3_credentials');master.clear();
    agent({'type':'sync_bootstrap_cancel'}).catchError((Object _)=><String,dynamic>{});
    unawaited(SyncCiphertext.release(remote['remote_file']));
    setState((){preview={};remote={};busy=false;opening=false;error=tr('sync.s3.restoreInterrupted');});
  }

  Future<void> load() async {
    if (busy || opened) return;
    final previousFile = remote['remote_file'];
    final epoch = ++generation;
    setState(() {
      busy = true; error = ''; preview = {}; remote = {}; progress = 'sync.bootstrap.reading';
      template = null; templateChanges = {}; useTemplate = false; templateWarning = '';
    });
    try {
      await SyncCiphertext.release(previousFile);
      await agent({'type': 'sync_bootstrap_cancel'});
      final value = await native('webdavBootstrapRead', draft);
      if (mounted && epoch == generation) {
        setState(() => remote = value);
        if(!aws)await loadTemplate(epoch);
      } else { await SyncCiphertext.release(value['remote_file']); }
    } catch (problem) { if (mounted && epoch == generation) setState(() => error = message(problem)); }
    finally { if (mounted && epoch == generation) setState(() { busy = false; progress = ''; }); }
  }

  Future<void> loadTemplate(int epoch) async {
    try {
      final result = await native('webdavBootstrapTemplate', draft);
      final document = result['template'];
      final checked = document is Map
          ? await agent({'type': 'settings_template_preview', 'template': document})
          : <String, dynamic>{};
      if (!mounted || epoch != generation) return;
      setState(() {
        template = checked['selection'] is Map ? Map<String, dynamic>.from(checked['selection'] as Map) : null;
        templateChanges = Map<String, dynamic>.from(checked['changes'] as Map? ?? {});
        useTemplate = false;
        templateWarning = '';
      });
    } catch (_) {
      if (mounted && epoch == generation) setState(() => templateWarning = 'sync.template.readFailed');
    }
  }

  Future<void> retryTemplate() async {
    if (busy) return;
    final epoch = generation;
    setState(() => busy = true);
    try { await loadTemplate(epoch); }
    finally { if (mounted && epoch == generation) setState(() => busy = false); }
  }

  Widget templateChange(MapEntry<String, dynamic> change) {
    const labels = {
      'auto_unlock_on_wake': 'settings.security.autoUnlockOnWake',
      'simplify_single_confirmation': 'sync.template.simplify',
      'vault_idle_seconds': 'settings.build.text.item6',
      'sensitive_auth_seconds': 'settings.build.text.item8',
      'browser_idle_seconds': 'settings.build.text.item10',
      'clipboard_clear_seconds': 'settings.build.text.item12',
      'master_password_days': 'settings.build.text.item14',
      'master_password_idle_hours': 'settings.build.text.item16',
      'ssh_sign_policy': 'settings.build.text.item18',
      'git_ssh_auth_seconds': 'ssh.git.authorization.reuseSetting',
      'git_ssh_trusted_repositories': 'ssh.git.trust.setting',
      'password_history_limit': 'settings.build.text.item23',
      'password_reminder_days': 'settings.build.text.item25',
      'restore_interval_hours': 'settings.build.text.item28',
      'restore_keep_count': 'settings.build.text.item30',
      'theme': 'settings.theme.label',
      'accent_color': 'theme.colors.title',
      'language': 'settings.language.label',
      'log_level': 'settings.build.text.item32',
      'log_max_mb': 'settings.build.text.item34',
      'log_backup_count': 'settings.build.text.item36',
    };
    const units = {
      'vault_idle_seconds': 'common.units.seconds',
      'sensitive_auth_seconds': 'common.units.seconds',
      'browser_idle_seconds': 'common.units.seconds',
      'clipboard_clear_seconds': 'common.units.seconds',
      'master_password_days': 'common.units.days',
      'master_password_idle_hours': 'common.units.hours',
      'git_ssh_auth_seconds': 'common.units.seconds',
      'password_history_limit': 'common.units.items',
      'password_reminder_days': 'common.units.days',
      'restore_interval_hours': 'common.units.hours',
      'restore_keep_count': 'common.units.copies',
    };
    final value = change.value;
    String text;
    if (value is bool) {
      text = tr(value ? 'sync.template.on' : 'sync.template.off');
    } else if (change.key == 'ssh_sign_policy') {
      const choices = {'session': 'settings.build.text.item19', 'confirm': 'settings.build.text.item20', 'biometric': 'settings.build.text.item21'};
      text = choices.containsKey(value) ? tr(choices[value]!) : value.toString();
    } else if (value is List) {
      text = value.isEmpty ? '—' : value.join('\n');
    } else {
      final unit = units[change.key];
      text = unit == null ? value.toString() : '$value ${tr(unit)}';
    }
    return ListTile(dense: true,
      title: Text(labels.containsKey(change.key) ? tr(labels[change.key]!) : change.key),
      subtitle: SelectableText(text));
  }

  Future<void> decrypt() async {
    if (busy || (remote['remote_file'] is! Map && remote['remote_ovb'] is! String) || master.text.isEmpty) return;
    final epoch = ++generation;
    final input = remote;
    var completed = false;
    setState(() { busy = true; error = ''; progress = 'sync.bootstrap.decrypting'; });
    try {
      final value = await agent({'type': 'sync_bootstrap_prepare', 'head': input['head'], 'location': input['location'],
        if (input['remote_file'] != null) 'remote_file': input['remote_file'] else 'remote_ovb': input['remote_ovb'],
        'password': master.text});
      completed = true;
      await SyncCiphertext.release(input['remote_file']);
      if (mounted && epoch == generation) setState(() { preview = value; remote.remove('remote_ovb'); remote.remove('remote_file'); });
    } catch (problem) { if (mounted && epoch == generation) setState(() => error = message(problem)); }
    finally {
      if (!completed && (!mounted || epoch != generation)) await SyncCiphertext.release(input['remote_file']);
      if (mounted && epoch == generation) setState(() { busy = false; progress = ''; });
    }
  }

  dynamic sorted(dynamic value) {
    if (value is Map) { final keys = value.keys.cast<String>().toList()..sort(); return {for (final key in keys) key: sorted(value[key])}; }
    if (value is List) return value.map(sorted).toList();
    return value;
  }

  Future<void> open() async {
    if (busy || preview['plan_id'] is! String) return;
    final epoch = ++generation;
    final secret = master.text;
    Map<String, dynamic>? checkedRemote;
    setState(() { busy = true; opening = true; error = ''; warning = ''; progress = 'sync.bootstrap.opening'; });
    try {
      if (restoredPath == null) {
        // 确认前重读入口；无 ETag 的只读服务器也必须比较完整入口，不能凭文件名猜测版本。
        final current = await native('webdavBootstrapRead', {...draft, if (remote['etag'] is String) 'etag': remote['etag']});
        checkedRemote = current;
        if (!mounted || epoch != generation) return;
        if ((aws && current['etag']!=remote['etag']) || (current['not_modified'] != true && jsonEncode(sorted(current['head'])) != jsonEncode(sorted(remote['head'])))) {
          await agent({'type': 'sync_bootstrap_cancel'});
          setState(() { preview = {}; remote = current; });
          checkedRemote = null;
          throw AgentException('remote_changed', tr('sync.bootstrap.changed'));
        }
        final restored = await agent({'type': aws?'sync_bootstrap_activate':'sync_bootstrap_apply', 'plan_id': preview['plan_id']});
        restoredPath = restored['target_dir'] as String;
        if(aws){
          if(restored['bootstrap_activated']!=true || restored['vault_id']!=preview['vault_id'] ||
              restored['vault_lock_generation'] is! int){
            throw AgentException('restore_activation',tr('sync.s3.activateFailed',args:{'path':restoredPath!}));
          }
          restoredId=restored['vault_id'] as String;activatedGeneration=restored['vault_lock_generation'] as int;
          AgentBridge.activePartitionId=AgentBridge.personalPartitionId;
        }
      }
      if (!mounted || epoch != generation) return;
      Object? driveProbeFailure;
      if (draft['drive_connection'] case final GoogleDriveConnection session) {
        try {
          // 此时快照已经验证并恢复，即使连接探测失败也可以继续离线打开。
          await GoogleDriveSync.instance.checkPublication(session, restoring: true);
        } catch (problem) {
          driveProbeFailure = problem;
        }
        if (!mounted || epoch != generation) return;
      }
      if(!aws) await AgentBridge.vaultOpenDir(restoredPath!);
      if (!mounted || epoch != generation) return;
      if(aws&&(restoredId==null||activatedGeneration==null))throw AgentException('restore_activation',tr('sync.s3.activateFailed',args:{'path':restoredPath!}));
      final ok=aws?await AgentBridge.unlockRestoredPassword(secret,restoredId!,activatedGeneration!):await AgentBridge.unlockWithPassword(secret);
      if (!ok) {
        throw AgentException('bad_unlock', tr('sync.bootstrap.openFailed'));
      }
      if (!mounted || epoch != generation) return;
      if(aws){
        final live=await agent({'type':'status'});
        if(!mounted||epoch!=generation)return;
        if(live['unlocked']!=true||live['vault_id']!=restoredId||live['vault_lock_generation']!=activatedGeneration)throw AgentException('locked',tr('sync.errors.locked'));
      }
      opened = true;
      if(!aws){
        try { await AgentBridge.setSyncHostName(host.text.trim()); }
        catch (problem) { warning = message(problem); }
      }
      if (!mounted || epoch != generation) return;
      setState(() => progress = 'sync.bootstrap.connecting');
      try {
        if (driveProbeFailure != null) throw driveProbeFailure;
        // 验证成功的主密码授权覆盖本次初始化；传输认证始终使用独立的 WebDAV 密码。
        if(aws){
          final local=await agent({'type':'status'});
          if(!mounted||epoch!=generation)return;
          if(local['unlocked']!=true||local['vault_id']!=restoredId||local['vault_lock_generation']!=activatedGeneration)throw AgentException('locked',tr('sync.errors.locked'));
          await native('s3BootstrapSave',{...draft,'restored_head':remote['head'],'restored_etag':remote['etag'],'restored_generation':activatedGeneration});
        }else{
          await native('webdavSave', {...draft, 'verify': true});
        }
        if (!mounted || epoch != generation) return;
        final finished = await agent({'type': 'sync_bootstrap_finish', 'head': remote['head'], 'location': remote['location'],
          if (!aws && useTemplate && template != null) 'template': template});
        connected = true;
        if (finished['template_failed'] == true) {
          warning = [warning, tr('sync.template.applyFailed')].where((v) => v.isNotEmpty).join('\n');
        } else if (useTemplate && template != null) {
          try {
            final local = await agent({'type': 'app_settings_get'});
            if (local['settings'] case final Map settings) AppPresentation.instance.apply(Map<String, dynamic>.from(settings));
          } catch (_) {
            warning = [warning, tr('bundle.settingsRefreshFailed')].where((v) => v.isNotEmpty).join('\n');
          }
          AgentBridge.notifySettingsChanged();
        }
      } catch (problem) {
        warning = [warning, tr(revision?'sync.cloud.bootstrapOffline':aws?'sync.s3.bootstrapOffline':'sync.bootstrap.offlineReason', args: {'reason': message(problem)})].where((v) => v.isNotEmpty).join('\n');
      }
      if(aws){draft.remove('s3_credentials');draft.remove('cloud_session');}
      if (mounted) master.clear();
    } catch (problem) { if (mounted && epoch == generation) setState(() => error = message(problem)); }
    finally {
      await SyncCiphertext.release(checkedRemote?['remote_file']);
      if (mounted && epoch == generation) setState(() { busy = false; opening = false; progress = ''; });
    }
  }

  Future<void> cancel() async {
    if (opening || cancelling) return;
    setState(() => cancelling = true);
    ++generation;
    try { await native('webdavCancel'); }
    catch (_) { /* 取消网络失败也应释放本地待恢复计划。 */ }
    try { await agent({'type': 'sync_bootstrap_cancel'}); }
    catch (_) { /* 关闭窗口时的清理还有 dispose 兜底，失败不阻止用户退出。 */ }
    finally { await SyncCiphertext.release(remote['remote_file']); if (mounted) Navigator.pop(context); }
  }

  Future<void> reconfigure() async {
    if (busy || opened || (aws && restoredPath!=null)) return;
    final next = await WebDavSyncPage.configurationDraft(context, bootstrap: true, initialSettings: draft);
    if (next == null || !mounted) return;
    draft['password'] = ''; draft.clear(); draft.addAll(next);
    master.clear(); await load();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    ++generation;
    if (busy) native('webdavCancel').catchError((Object _) => <String, dynamic>{});
    agent({'type': 'sync_bootstrap_cancel'}).catchError((Object _) => <String, dynamic>{});
    unawaited(SyncCiphertext.release(remote['remote_file']));
    if(aws){draft.remove('s3_credentials');draft.remove('cloud_session');}
    master.dispose(); host.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final counts = preview['counts'] as Map? ?? {};
    const kinds = {'login': 'login', 'totp': 'mfa', 'ssh': 'ssh', 'ssh_key': 'ssh', 'server_login': 'server', 'passkey': 'passkey',
      'recovery_codes': 'recovery', 'secure_note': 'note', 'trash': 'trash'};
    return PopScope(canPop: !opening && !busy && !cancelling, child: AppEditDialog(
      title: LText(opened ? 'sync.bootstrap.opened' : 'sync.bootstrap.title'),
      content: SizedBox(width: appEditDialogWidth(context), child: SingleChildScrollView(child: Column(mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          if (busy) ...[const LinearProgressIndicator(), const SizedBox(height: 12), LText(progress), const SizedBox(height: 12)],
          if (error.isNotEmpty) AppNotice(error),
          if (warning.isNotEmpty) AppNotice(warning),
          if (opened) ...[
            LText(connected ? revision?'sync.cloud.connected':aws?'sync.s3.bootstrapConnected':'sync.bootstrap.connected' : 'sync.bootstrap.offline'),
            const SizedBox(height: 12), SelectableText(restoredPath ?? ''),
          ] else if (remote['empty'] == true) ...[
            LText(revision?'sync.cloud.empty':aws?'sync.s3.bootstrapEmpty':'sync.bootstrap.empty'),
          ] else if (preview.isNotEmpty) ...[
            const LText('sync.bootstrap.previewHelp'),
            const SizedBox(height: 12), LText('sync.bootstrap.identity', args: {'id': preview['vault_id'] ?? ''}),
            if ((preview['host_name']?.toString() ?? '').isNotEmpty) LText('sync.bootstrap.publisher', args: {'host': preview['host_name']}),
            if (remote['modified'] is String) LText('sync.bootstrap.modified', args: {'time': remote['modified']}),
            const SizedBox(height: 16),
            for (final entry in counts.entries) ListTile(dense: true, contentPadding: EdgeInsets.zero,
              title: LText(entry.key == 'trash' ? 'credentials.trash.title' : 'sync.itemType.${kinds[entry.key] ?? 'record'}'), trailing: Text(entry.value.toString())),
            if(!aws) AppFieldRow(label: tr('vault.syncHost.label'), help: tr('vault.syncHost.help'), child: TextField(controller: host, enabled: !busy, maxLength: 128)),
          ] else if (remote['head'] is Map) ...[
            LText(aws?'sync.s3.bootstrapPassword':'sync.bootstrap.passwordHelp'),
            const SizedBox(height: 12), TextField(controller: master, obscureText: true, enabled: !busy, autofocus: true,
              autocorrect: false, enableSuggestions: false, enableIMEPersonalizedLearning: false,
              decoration: InputDecoration(labelText: tr('sync.initial.remotePassword')), onSubmitted: (_) => decrypt()),
          ],
          if (!opened && templateWarning.isNotEmpty) ...[
            AppNotice(templateWarning),
            TextButton(onPressed: busy ? null : retryTemplate, child: const LText('sync.template.retry')),
          ],
          if (!opened && (preview.isNotEmpty || remote['empty'] == true) && template != null) ...[
            CheckboxListTile(
              value: useTemplate,
              onChanged: busy ? null : (value) => setState(() => useTemplate = value == true),
              title: const LText('sync.template.adopt'),
              subtitle: const LText('sync.template.review'),
            ),
            if (templateChanges.isEmpty) const LText('sync.template.noChanges'),
            for (final change in templateChanges.entries) templateChange(change),
          ],
        ]))),
      actions: [
        if (!opened) TextButton(onPressed: opening || cancelling ? null : cancel, child: const LText('common.cancel')),
        if (!opened && !busy && (!aws||restoredPath==null)) TextButton(onPressed: cancelling ? null : reconfigure, child: const LText('sync.bootstrap.reconfigure')),
        if (!opened && !busy && remote['head'] is! Map) TextButton(onPressed: cancelling ? null : load, child: const LText('sync.bootstrap.reload')),
        if (!opened && preview.isEmpty && remote['head'] is Map) FilledButton(onPressed: busy || cancelling ? null : decrypt, child: const LText('sync.bootstrap.decrypt')),
        if (!opened && preview.isNotEmpty) ...[
          TextButton(onPressed: busy || cancelling ? null : load, child: const LText('sync.bootstrap.reload')),
          FilledButton(onPressed: busy || cancelling ? null : open, child: const LText('sync.bootstrap.open')),
        ],
        if (!opened && remote['empty'] == true && !aws)
          FilledButton(onPressed: busy || cancelling ? null : () {
            widget.onCreateTemplate(useTemplate ? template : null);
            Navigator.pop(context, WebDavBootstrapOutcome.createNew);
          }, child: const LText('setup.create')),
        if (opened) FilledButton(onPressed: busy ? null : () => Navigator.pop(context, WebDavBootstrapOutcome.opened), child: const LText('common.close')),
      ],
    ));
  }
}
