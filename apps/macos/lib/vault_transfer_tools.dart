import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show PlatformException;
import 'agent_bridge.dart';
import 'app_ui.dart';
import 'google_password_import.dart';
import 'touch_id_gate.dart';
import 'vault_bundle_tools.dart';
import 'vault_tools.dart';

enum VaultTransferTool {
  exportJson, importJson, verifyRecovery, resetRecovery;
  String get label => 'vaultTools.maintenance.$name';
}

enum _OvbPurpose { restore, verify, rehearse }

Future<(bool, String)?> askOvbRecoveryCredential(BuildContext context) =>
    _askOvbCredential(context, _OvbPurpose.restore);

Future<(bool, String)?> _askOvbCredential(
  BuildContext context, _OvbPurpose purpose,
) async {
  final verifying = purpose == _OvbPurpose.verify;
  final rehearsing = purpose == _OvbPurpose.rehearse;
  final input = TextEditingController();
  final form = GlobalKey<FormState>();
  ModalRoute<(bool, String)>? route;
  var useRecovery = false;
  try {
    return await showDialog<(bool, String)>(context: context, builder: (dialogContext) {
      route = ModalRoute.of<(bool, String)>(dialogContext);
      return StatefulBuilder(builder: (context, update) {
        void submit() {
          if (form.currentState?.validate() != true) return;
          Navigator.pop(context, (useRecovery, useRecovery ? input.text.trim() : input.text));
        }

        return AlertDialog(
          title: LText(rehearsing ? 'vaultTransfer.rehearseOvb' : verifying ? 'vaultTransfer.verifyOvb' : 'vaultTransfer.restoreOvb'),
          scrollable: verifying || rehearsing,
          content: SizedBox(width: appEditDialogWidth(context), child: Form(key: form,
            child: Column(mainAxisSize: MainAxisSize.min, children: [
              AppNotice(rehearsing ? 'vaultTransfer.rehearseHelp' : verifying ? 'vaultTransfer.verifyOvbHelp' : 'vaultTransfer.restoreOvbHelp'),
              if (!verifying)
                CheckboxListTile(contentPadding: EdgeInsets.zero, value: useRecovery,
                  title: const LText('bundle.useRecovery'), onChanged: (value) => update(() {
                    useRecovery = value == true;
                    input.clear();
                    form.currentState?.reset();
                  })),
              TextFormField(controller: input, obscureText: true, autofocus: true,
                autocorrect: false, enableSuggestions: false, enableIMEPersonalizedLearning: false,
                decoration: InputDecoration(labelText: tr(useRecovery ? 'vault.fields.recoveryKey' : 'bundle.sourcePassword')),
                validator: (value) {
                  if ((useRecovery ? value?.trim() : value)?.isNotEmpty == true) return null;
                  if (verifying) return tr('android.backup.stage.password');
                  return tr(useRecovery ? 'vault.recoverOvb.recoveryKeyRequired' : 'vault.recoverOvb.passwordRequired');
                },
                onFieldSubmitted: (_) => submit()),
            ]),
          )),
          actions: [
            TextButton(onPressed: () => Navigator.pop(context), child: const LText('common.cancel')),
            FilledButton(onPressed: submit, child: LText(rehearsing ? 'vaultTransfer.rehearseRun' : verifying ? 'auth.verify' : 'common.restore')),
          ],
        );
      });
    });
  } finally {
    await route?.completed;
    input.dispose();
  }
}

Future<bool> verifyOvbBackup(
  BuildContext context, {
  required bool Function() isUnlocked,
  void Function(String)? onStageChanged,
}) async {
  if (!context.mounted || !isUnlocked()) return false;
  onStageChanged?.call('android.backup.stage.chooseFile');
  final path = await AgentBridge.pickOvbFile();
  if (path == null) return false;
  try {
    if (!context.mounted || !isUnlocked()) return false;
    onStageChanged?.call('android.backup.stage.password');
    final credentials = await _askOvbCredential(context, _OvbPurpose.verify);
    if (credentials == null || !context.mounted || !isUnlocked()) return false;
    onStageChanged?.call('vaultTransfer.verifyOvbChecking');
    await AgentBridge.verifyOvb(path, credentials.$2);
    return context.mounted && isUnlocked();
  } on AgentException catch (error) {
    if (error.code == 'locked' || !context.mounted || !isUnlocked()) return false;
    rethrow;
  } finally {
    // Android 的选择器返回缓存副本，macOS 返回原文件路径。
    if (Platform.isAndroid) {
      try {
        await File(path).delete();
      } on PathNotFoundException {
        // 锁库时原生端可能已经清理了副本。
      }
    }
  }
}

/// Return only a message key. Android supplies an opaque read ticket; macOS supplies the original path.
Future<String?> rehearseOvbBackup(
  BuildContext context, {
  required bool Function() isUnlocked,
  int? androidLimit,
  void Function(String)? onStageChanged,
}) async {
  if (!context.mounted || !isUnlocked()) return null;
  if (Platform.isAndroid && (androidLimit == null || androidLimit <= 0)) {
    throw AgentException('ovb_rehearsal', 'vaultTransfer.rehearseSource');
  }
  onStageChanged?.call('android.backup.stage.chooseFile');
  String? picked;
  try {
    picked = Platform.isAndroid ? await AgentBridge.pickAndroidRehearsalInput(androidLimit!)
        : await AgentBridge.pickOpenFile();
    final path = picked;
    if (path == null) return null;
    if (!context.mounted || !isUnlocked()) return null;
    onStageChanged?.call('android.backup.stage.password');
    final credential = await _askOvbCredential(context, _OvbPurpose.rehearse);
    if (credential == null || !context.mounted || !isUnlocked()) return null;
    onStageChanged?.call('vaultTransfer.rehearseWorking');
    await AgentBridge.rehearseOvb(path, credential.$2, useRecovery: credential.$1);
    if (!context.mounted || !isUnlocked()) return null;
    return credential.$1 ? 'vaultTransfer.rehearseKeyOK' : 'vaultTransfer.rehearsePasswordOK';
  } on AgentException catch (e) {
    if (e.code == 'locked' || e.code == 'rehearsal_cancelled' || !context.mounted || !isUnlocked()) return null;
    rethrow;
  } on PlatformException catch (e) {
    if (e.code == 'locked' || !context.mounted || !isUnlocked()) return null;
    rethrow;
  } finally {
    if (Platform.isAndroid && picked != null) {
      // This is a native ticket for an anonymous file, never a pathname or the selected document.
      try { await AgentBridge.releaseRehearsalInput(picked); }
      on PlatformException { throw AgentException('ovb_rehearsal', 'vaultTransfer.rehearseCleanup'); }
    }
  }
}

Future<String?> _askRestorePointPassword(BuildContext context, {bool verifying = false}) async {
  final controller = TextEditingController();
  final form = GlobalKey<FormState>();
  ModalRoute<String>? route;
  try {
    return await showDialog<String>(
      context: context,
      builder: (ctx) {
        route = ModalRoute.of<String>(ctx);
        return AlertDialog(
          title: LText(verifying ? 'restorePoint.verify.action' : 'credentials.recoverPoint.text'),
          content: Form(key: form, child: SizedBox(width: appEditDialogWidth(ctx), child: Column(
            mainAxisSize: MainAxisSize.min,
            children: appFormFields([
              LText(verifying ? 'restorePoint.verify.passwordRequired' : 'credentials.recoverPoint.text.item2'),
              AppFieldRow(label: tr('credentials.recoverPoint.text.item3'), child: TextFormField(controller: controller, obscureText: true, autofocus: true,
                autocorrect: false, enableSuggestions: false, enableIMEPersonalizedLearning: false,
                validator: (value) => (value ?? '').isEmpty ? tr('vault.recoverOvb.passwordRequired') : null,
                decoration: InputDecoration())),
            ]),
          ))),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx), child: const LText('common.cancel')),
            FilledButton(onPressed: () {
              if (form.currentState?.validate() == true) Navigator.pop(ctx, controller.text);
            }, child: LText(verifying ? 'auth.verify' : 'common.continue')),
          ],
        );
      },
    );
  } finally { await route?.completed; controller.dispose(); }
}

Future<bool> verifyRestorePointReadability(
  BuildContext context,
  int createdAtMs, {
  required bool Function() isCurrent,
  void Function(String)? onStageChanged,
}) async {
  bool available() => context.mounted && isCurrent();
  if (!available()) return false;
  try {
    onStageChanged?.call('restorePoint.verify.checking');
    try {
      await AgentBridge.verifyRestorePoint(createdAtMs);
    } on AgentException catch (error) {
      if (!available()) return false;
      if (error.code != 'restore_point_verify' || error.message != 'restorePoint.verify.passwordRequired') rethrow;
      onStageChanged?.call('android.backup.stage.password');
      final password = await _askRestorePointPassword(context, verifying: true);
      if (password == null || !available()) return false;
      onStageChanged?.call('restorePoint.verify.checking');
      await AgentBridge.verifyRestorePoint(createdAtMs, password: password);
    }
    return available();
  } catch (_) {
    if (!available()) return false;
    rethrow;
  }
}

Future<void> showVaultTransferTool(BuildContext context, VaultTransferTool tool, {required ValueChanged<String> onRecoveryKey}) async {
  final password = TextEditingController();
  final repeat = TextEditingController();
  final recovery = TextEditingController();
  final importing = tool == VaultTransferTool.importJson;
  final verifying = tool == VaultTransferTool.verifyRecovery;
  final resetting = tool == VaultTransferTool.resetRecovery;
  var busy = false, saved = false;
  String error = '', result = '', newKey = '';
  ModalRoute<void>? route;
  try {
    await showDialog<void>(context: context, barrierDismissible: false, builder: (ctx) {
      route ??= ModalRoute.of<void>(ctx);
      return StatefulBuilder(builder: (ctx, update) {
        Future<void> submit() async {
          if (busy) return;
          if ((!verifying && password.text.isEmpty) || ((verifying || resetting) && recovery.text.trim().isEmpty)) {
            update(() => error = tr('vaultTools.maintenance.required')); return;
          }
          if (importing && (password.text.runes.length < 8 || password.text != repeat.text)) {
            update(() => error = tr('vaultTools.maintenance.passwordMismatch')); return;
          }
          final secret = password.text;
          final oldKey = recovery.text.trim();
          update(() { busy = true; error = ''; });
          try {
            if (tool == VaultTransferTool.exportJson) {
              final path = await AgentBridge.pickSaveFile('credpivot-plaintext.json');
              if (path == null || !ctx.mounted) return;
              await AgentBridge.request({'type': 'vault_export_json', 'output_path': path, 'password': secret});
              if (ctx.mounted) update(() => result = path);
            } else if (importing) {
              final input = await AgentBridge.pickOpenFile();
              if (input == null || !ctx.mounted) return;
              final target = await AgentBridge.pickDirectory();
              if (target == null || !ctx.mounted) return;
              final response = AgentBridge.payloadOf(await AgentBridge.request({
                'type': 'vault_import_json', 'input_path': input, 'target_dir': target, 'password': secret,
              }));
              onRecoveryKey(response['new_recovery_key'].toString());
              if (ctx.mounted) update(() { newKey = response['new_recovery_key'].toString(); result = target; });
            } else if (verifying) {
              await AgentBridge.verifyRecoveryKey(oldKey);
              AgentBridge.notifyVaultChanged();
              if (ctx.mounted) update(() => result = tr('vaultTools.maintenance.verified'));
            } else {
              final response = AgentBridge.payloadOf(await AgentBridge.request({
                'type': 'vault_reset_recovery_key', 'password': secret, 'recovery_key': oldKey,
              }));
              onRecoveryKey(response['new_recovery_key'].toString());
              AgentBridge.notifyVaultChanged();
              if (ctx.mounted) update(() { newKey = response['new_recovery_key'].toString(); result = tr('vaultTools.maintenance.resetDone'); });
            }
            if (ctx.mounted && result.isNotEmpty) { password.clear(); repeat.clear(); recovery.clear(); }
          } catch (e) {
            if (ctx.mounted) update(() => error = e is AgentException ? AgentBridge.friendlyMessage(e) : tr('common.operationFailed'));
          } finally {
            if (ctx.mounted) update(() => busy = false);
          }
        }
        return PopScope(canPop: !busy && (newKey.isEmpty || saved), child: AlertDialog(
          title: LText(tool.label),
          content: SizedBox(width: 520, child: SingleChildScrollView(child: Column(mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            LText('vaultTools.maintenance.${tool.name}Help'),
            const SizedBox(height: 16),
            if (result.isEmpty) ...[
              if (!verifying) ...[
                AppFieldRow(label: tr(importing ? 'vaultTools.maintenance.newPassword' : 'vault.vaultOverview.text.item19'), child: TextField(
                  controller: password, obscureText: true, enabled: !busy, decoration: const InputDecoration())),
                const SizedBox(height: 12),
              ],
              if (importing) ...[
                AppFieldRow(label: tr('vaultTools.maintenance.repeatPassword'), child: TextField(
                  controller: repeat, obscureText: true, enabled: !busy, decoration: const InputDecoration())),
                const SizedBox(height: 12),
              ],
              if (verifying || resetting) AppFieldRow(label: tr('vault.fields.recoveryKey'), child: TextField(
                controller: recovery, obscureText: true, enabled: !busy, decoration: const InputDecoration())),
            ] else ...[
              LText('vaultTools.maintenance.completed'), SelectableText(result),
              if (newKey.isNotEmpty) ...[
                const SizedBox(height: 16),
                const LText('vaultTools.maintenance.saveKey'),
                SelectableText(newKey),
                CheckboxListTile(contentPadding: EdgeInsets.zero, value: saved,
                  onChanged: (v) => update(() { saved = v == true; onRecoveryKey(saved ? '' : newKey); }), title: const LText('vaultTools.maintenance.savedKey')),
              ],
            ],
            if (error.isNotEmpty) Padding(padding: const EdgeInsets.only(top: 12), child: Text(error, style: TextStyle(color: Theme.of(ctx).colorScheme.error))),
          ]))),
          actions: [
            TextButton(onPressed: busy || (newKey.isNotEmpty && !saved) ? null : () => Navigator.pop(ctx),
              child: LText(result.isEmpty ? 'common.cancel' : 'common.close')),
            if (result.isEmpty) FilledButton(onPressed: busy ? null : submit,
              child: LText(busy ? 'common.saving' : tool.label)),
          ],
        ));
      });
    });
    await route?.completed;
  } finally { password.dispose(); repeat.dispose(); recovery.dispose(); }
}

class VaultTransferPage extends StatefulWidget {
  const VaultTransferPage({super.key, required this.unlocked, required this.busy,
    required this.pendingRecoveryKey, required this.onRecoveryKey,
    required this.onChanged, required this.onVaultSwitched,
    required this.onExportOvb, required this.onRecoverOvb});

  final bool unlocked, busy, pendingRecoveryKey;
  final ValueChanged<String> onRecoveryKey;
  final Future<void> Function() onChanged, onExportOvb, onRecoverOvb;
  final VoidCallback onVaultSwitched;

  @override
  State<VaultTransferPage> createState() => _VaultTransferPageState();
}

class _VaultTransferPageState extends State<VaultTransferPage> {
  int _loadGeneration = 0;
  int _verifyGeneration = 0;
  Map<String, dynamic> _backupStatus = {};
  List<Map<String, dynamic>> _restorePoints = [];
  String _log = '';
  bool _working = false;
  bool get _busy => widget.busy || _working;

  void _onVaultChanged() { if (mounted && widget.unlocked) _loadAll(); }

  @override
  void initState() {
    super.initState();
    AgentBridge.vaultChanges.addListener(_onVaultChanged);
    if (widget.unlocked) {
      _loadAll();
    }
  }

  @override
  void dispose() {
    AgentBridge.vaultChanges.removeListener(_onVaultChanged);
    super.dispose();
  }

  Future<void> _loadAll() async {
    if (!widget.unlocked) return;
    final generation = ++_loadGeneration;
    try {
      final backupStatus = await AgentBridge.backupStatus();
      final restorePoints = await AgentBridge.listRestorePoints();
      // 页面保留在导航栈中，旧请求不能把锁定前的数据重新写回。
      if (!mounted || !widget.unlocked || generation != _loadGeneration) return;
      setState(() {
        _backupStatus = backupStatus;
        _restorePoints = restorePoints;
      });
    } on AgentException catch (e) {
      if (mounted && widget.unlocked && generation == _loadGeneration) {
        setState(() => _log = AgentBridge.diagnosticMessage(e));
      }
    }
  }

  Future<void> _run(Future<void> Function() action) async {
    if (_busy) return;
    setState(() { _working = true; _log = ''; });
    try {
      await action();
    } catch (error) {
      if (mounted) setState(() => _log = error is AgentException
          ? AgentBridge.diagnosticMessage(error) : tr('common.operationFailed'));
    } finally {
      if (mounted) setState(() => _working = false);
    }
  }

  Future<void> _bundle({required bool importing}) async {
    await showVaultBundleTool(context, importing: importing);
    if (!mounted) return;
    if (importing) await widget.onChanged();
    if (mounted) await _loadAll();
  }

  Future<void> _verifyOvb() async {
    try {
      final verified = await verifyOvbBackup(context, isUnlocked: () => widget.unlocked);
      if (!verified || !mounted || !widget.unlocked) return;
      setState(() => _log = tr('vaultTransfer.verifyOvbSuccess'));
      await _loadAll();
    } on AgentException catch (error) {
      if (!mounted || !widget.unlocked) return;
      if (error.code != 'vault') rethrow;
      setState(() => _log = tr('vaultTransfer.verifyOvbFailed'));
    }
  }

  Future<void> _rehearseOvb() async {
    final generation = ++_verifyGeneration;
    bool current() => mounted && widget.unlocked && generation == _verifyGeneration;
    final result = await rehearseOvbBackup(context, isUnlocked: current);
    if (result != null && current()) setState(() => _log = tr(result));
  }

  Future<void> _transferJson(VaultTransferTool tool) async {
    await showVaultTransferTool(context, tool, onRecoveryKey: widget.onRecoveryKey);
    if (mounted) await widget.onChanged();
  }

  Future<void> _recoverPoint(Map<String, dynamic> point) async {
    String? password;
    if (point['requires_password'] == true) {
      password = await _askRestorePointPassword(context);
      if (password == null || !mounted) return;
    }
    final target = await AgentBridge.pickDirectory();
    if (target == null || !mounted) return;
    if (!await requireTouchId(context, reason: tr('credentials.recoverPoint.reason')) || !mounted) return;
    final ts = point['created_at_ms'] as int? ?? 0;
    try {
      await AgentBridge.recoverRestorePoint(ts, target, password: password);
      await AgentBridge.lockVault();
      await AgentBridge.vaultOpenDir(target);
      widget.onVaultSwitched();
      if (mounted) setState(() => _log = tr('credentials.recoverPoint.text.item4', args: {'target': target}));
    } on AgentException catch (e) {
      if (mounted) setState(() => _log = AgentBridge.diagnosticMessage(e));
    }
  }

  Future<void> _verifyRestorePoint(Map<String, dynamic> point) async {
    final generation = _verifyGeneration;
    final verified = await verifyRestorePointReadability(
      context,
      (point['created_at_ms'] as num).toInt(),
      isCurrent: () => widget.unlocked && generation == _verifyGeneration,
      onStageChanged: (stage) => setState(() => _log = tr(stage)),
    );
    if (mounted && widget.unlocked && generation == _verifyGeneration) {
      setState(() => _log = verified ? tr('restorePoint.verify.passed') : '');
    }
  }

  Future<void> _migrateVault() async {
    if (!mounted || !widget.unlocked) return;
    final target = await AgentBridge.pickDirectory();
    if (target == null || !mounted || !widget.unlocked) return;
    // 系统目录选择可能耗时很久，应在选定目标后才取得短期敏感授权。
    if (!await requireTouchId(context, reason: tr('credentials.migrateVault.reason')) || !mounted) return;
    try {
      await AgentBridge.migrateVault(target);
      if (!mounted) return;
      setState(() => _log = tr('credentials.migrateVault.text', args: {'target': target}));
      await _loadAll();
    } on AgentException catch (e) {
      if (mounted) setState(() => _log = AgentBridge.diagnosticMessage(e));
    }
  }

  @override
  void didUpdateWidget(covariant VaultTransferPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!widget.unlocked && oldWidget.unlocked) {
      _loadGeneration++;
      _verifyGeneration++;
      _backupStatus = {};
      _restorePoints = [];
      _log = '';
    } else if (widget.unlocked && !oldWidget.unlocked) {
      _loadAll();
    }
  }

  Widget _action(String label, IconData icon, Future<void> Function() run, {bool disabled = false}) =>
      OutlinedButton.icon(onPressed: _busy || disabled ? null : () => _run(run),
        icon: Icon(icon), label: LText(label));

  @override
  Widget build(BuildContext context) => ListView(
    padding: const EdgeInsets.fromLTRB(24, 6, 24, 24),
    children: [
      if (_log.isNotEmpty) AppNotice(_log),
      AppPanel(
        title: tr('vaultTransfer.backups'),
        subtitle: tr('vaultTransfer.backupsHelp'),
        icon: Icons.inventory_2_outlined,
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Wrap(spacing: 10, runSpacing: 10, children: [
            if (widget.unlocked) ...[
              _action('bundle.export', Icons.file_download_outlined, () => _bundle(importing: false)),
              _action('vault.vaultOverview.text.item22', Icons.file_download_outlined, () async {
                await widget.onExportOvb();
                if (mounted) await _loadAll();
              }),
              _action('vaultTransfer.verifyOvb', Icons.verified_user_outlined, _verifyOvb),
              _action('vaultTransfer.rehearseOvb', Icons.fact_check_outlined, _rehearseOvb),
            ],
            _action('vaultTransfer.restoreBundle', Icons.restore_outlined, () => _bundle(importing: true)),
            _action('vaultTransfer.restoreOvb', Icons.restore_outlined, widget.onRecoverOvb),
          ]),
          if (widget.unlocked) ...[
            const Divider(height: 28),
            ExpansionTile(
              tilePadding: EdgeInsets.zero,
              title: const LText('credentials.build.text.item34'),
              subtitle: const LText('credentials.build.description.item6'),
              children: [
                if (_restorePoints.isEmpty) AppNotice(tr('credentials.build.text.item44')),
                for (final point in _restorePoints)
                  ListTile(
                    contentPadding: EdgeInsets.zero,
                    leading: const Icon(Icons.restore_rounded),
                    title: Text(displayDateTime(point['created_at_ms'])),
                    subtitle: point['pre_sync']==true ? const LText('restorePoint.preSync') : null,
                    trailing: Row(mainAxisSize: MainAxisSize.min, children: [
                      TextButton(
                        onPressed: _busy ? null : () => _run(() => _verifyRestorePoint(point)),
                        child: const LText('restorePoint.verify.action'),
                      ),
                      OutlinedButton(
                        onPressed: _busy ? null : () => _run(() => _recoverPoint(point)),
                        child: const LText('common.restore'),
                      ),
                    ]),
                  ),
              ],
            ),
          ],
        ]),
      ),
      const SizedBox(height: 12),
      AppPanel(
        title: tr('credentials.build.title.item16'),
        subtitle: tr('vaultTransfer.migrationHelp'),
        icon: Icons.drive_file_move_outlined,
        child: Wrap(spacing: 10, runSpacing: 10, children: [
          if (widget.unlocked) ...[
            _action('credentials.build.text.item45', Icons.file_upload_outlined, () async {
              await importBitwardenWithPreview(context);
            }),
            _action('import.google.action', Icons.file_upload_outlined, () async {
              await importGooglePasswords(context);
            }),
            _action('credentials.build.text.item46', Icons.folder_outlined, _migrateVault),
            _action('vaultTools.maintenance.exportJson', Icons.file_download_outlined,
              () => _transferJson(VaultTransferTool.exportJson)),
          ],
          _action('vaultTools.maintenance.importJson', Icons.file_upload_outlined,
            () => _transferJson(VaultTransferTool.importJson), disabled: widget.pendingRecoveryKey),
        ]),
      ),
      if (widget.unlocked) ...[
        const SizedBox(height: 12),
        AppPanel(
          title: tr('credentials.build.title.item15'),
          subtitle: tr('credentials.build.description.item4'),
          icon: Icons.cloud_done_outlined,
          trailing: IconButton(onPressed: _busy ? null : () => _run(_loadAll),
            tooltip: tr('credentials.build.text.item33'), icon: const Icon(Icons.refresh_rounded)),
          child: Column(children: [
            _backupRow(tr('credentials.build.text.item34'), 'local_restore_verified_ms'),
            _backupRow(tr('credentials.build.text.item35'), 'ovb_export_verified_ms'),
            _backupRow(tr('credentials.build.text.item36'), 'ovb_decrypt_verified_ms'),
            _backupRow(tr('credentials.build.text.item37'), 'recovery_key_verified_ms'),
          ]),
        ),
      ],
    ],
  );

  Widget _backupRow(String title, String key) {
    final value = _backupStatus[key];
    final verified = value is num && value > 0;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 9),
      child: Row(children: [
        Icon(
            verified
                ? Icons.check_circle_outline_rounded
                : Icons.radio_button_unchecked_rounded,
            size: 18,
            color: verified ? AppColors.green : AppColors.muted),
        const SizedBox(width: 10),
        Expanded(child: Text(title)),
        const SizedBox(width: 12),
        Text(displayDateTime(value),
            style: Theme.of(context).textTheme.bodySmall),
      ]),
    );
  }
}
