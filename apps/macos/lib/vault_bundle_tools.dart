import 'package:flutter/material.dart';
import 'agent_bridge.dart';
import 'app_ui.dart';
import 'touch_id_gate.dart';
import 'vault_lock_coordinator.dart';

Future<void> showVaultBundleTool(BuildContext context, {required bool importing}) =>
    showDialog<void>(context: context, barrierDismissible: false,
      builder: (_) => _VaultBundleDialog(importing: importing));

class _VaultBundleDialog extends StatefulWidget {
  const _VaultBundleDialog({required this.importing});
  final bool importing;
  @override
  State<_VaultBundleDialog> createState() => _VaultBundleDialogState();
}

class _VaultBundleDialogState extends State<_VaultBundleDialog> {
  final password = TextEditingController();
  Map<String, dynamic>? preview;
  String input = '', result = '', error = '', warning = '';
  bool busy = false, restoreSettings = false, canRestore = false, currentVaultExists = false;
  bool useRecovery = false;
  bool get importing => widget.importing;

  @override
  void initState() { super.initState(); loadStatus(); }
  @override
  void dispose() { password.dispose(); super.dispose(); }

  Future<void> loadStatus() async {
    try {
      final status = AgentBridge.payloadOf(await AgentBridge.request({'type': 'status'}));
      if (!mounted) return;
      setState(() {
        currentVaultExists = status['vault_exists'] == true;
        canRestore = !currentVaultExists || status['unlocked'] == true;
        restoreSettings = canRestore;
      });
    } catch (_) { /* 仍可读取备份、恢复到独立目录。 */ }
  }

  Future<void> readBackup() async {
    setState(() { busy = true; error = ''; preview = null; input = ''; });
    try {
      final path = await AgentBridge.pickOpenFileOrDirectory();
      if (path == null || !mounted) return;
      final value = AgentBridge.payloadOf(await AgentBridge.request({'type': 'vault_inspect_bundle', 'input_path': path}));
      if (mounted) setState(() { input = path; preview = value; });
    } catch (e) { showError(e); }
    finally { if (mounted) setState(() => busy = false); }
  }

  void showError(Object e) {
    if (mounted) setState(() => error = e is AgentException ? AgentBridge.friendlyMessage(e) : tr('common.operationFailed'));
  }

  Future<void> submit() async {
    if (busy || password.text.isEmpty || (importing && preview == null)) return;
    setState(() { busy = true; error = ''; warning = ''; });
    try {
      if (importing) {
        // 先读取并展示预览，再由用户选择恢复位置。
        final target = await AgentBridge.pickDirectory();
        if (target == null || !mounted) return;
        if (restoreSettings && preview!['settings_present'] == true && currentVaultExists &&
            !await requireTouchId(context, reason: tr('bundle.restoreSettings'), confirmed: true)) return;
        if (!mounted) return;
        final value = AgentBridge.payloadOf(await AgentBridge.request({
          'type': 'vault_import_bundle', 'input_path': input, 'target_dir': target,
          'password': password.text, 'preview_token': preview!['preview_token'],
          'restore_settings': restoreSettings && preview!['settings_present'] == true, 'use_recovery': useRecovery,
        }));
        if (!mounted) return;
        // 保险库交付成功后，即使刷新界面失败，也保留恢复目录并明确报告。
        setState(() { result = target; warning = value['settings_warning']?.toString() ?? ''; password.clear(); });
          if (value['settings_restored'] == true) {
          AgentBridge.notifySettingsChanged();
          try { await AppPresentation.instance.load(); }
          catch (_) { if (mounted) setState(() => warning = tr('bundle.settingsRefreshFailed')); }
        }
      } else {
        final path = await AgentBridge.pickSaveFile('credpivot-backup.zip');
        if (path == null || !mounted) return;
        final value = AgentBridge.payloadOf(await AgentBridge.request({
          'type': 'vault_export_bundle', 'output_path': path, 'password': password.text,
        }));
        if (mounted) setState(() {
          result = path; password.clear();
          if (value['browser_settings_present'] != true) warning = tr('bundle.noBrowserSettings');
        });
      }
    } catch (e) { showError(e); }
    finally { if (mounted) setState(() => busy = false); }
  }

  Future<void> openRestored() async {
    setState(() { busy = true; error = ''; });
    try {
      await AgentBridge.request({'type': 'vault_open_dir', 'path': result});
      AgentBridge.activePartitionId = AgentBridge.personalPartitionId;
      notifyVaultLocked();
      AgentBridge.notifyVaultChanged();
    } catch (e) { showError(e); }
    finally { if (mounted) setState(() => busy = false); }
  }

  @override
  Widget build(BuildContext context) => PopScope(canPop: !busy, child: AlertDialog(
    title: LText(importing ? 'bundle.import' : 'bundle.export'),
    content: SizedBox(width: appEditDialogWidth(context), child: SingleChildScrollView(
      child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        LText(importing ? 'bundle.importHelp' : 'bundle.exportHelp'),
        const SizedBox(height: 16),
        if (busy) const LinearProgressIndicator(),
        if (result.isEmpty) ...[
          if (importing) ...[
            OutlinedButton.icon(onPressed: busy ? null : readBackup, icon: const Icon(Icons.folder_open),
              label: const LText('bundle.read')),
            if (input.isNotEmpty) SelectableText(input),
            if (preview != null) ...[
              const SizedBox(height: 12),
              LText('bundle.preview', args: {'vault': preview!['vault_id']}),
              if (preview!['settings_present'] == true) ...[
                CheckboxListTile(contentPadding: EdgeInsets.zero, value: restoreSettings,
                  onChanged: busy || !canRestore ? null : (v) => setState(() => restoreSettings = v == true),
                  title: const LText('bundle.restoreSettings'), subtitle: const LText('bundle.settingsHelp')),
                if (!canRestore) const AppNotice('bundle.unlockSettings'),
              ] else AppNotice(preview!['legacy'] == true ? 'bundle.legacy' : 'bundle.settingsDamaged'),
              CheckboxListTile(contentPadding: EdgeInsets.zero, value: useRecovery,
                onChanged: busy ? null : (v) => setState(() { useRecovery = v == true; password.clear(); }),
                title: const LText('bundle.useRecovery')),
            ],
          ],
          if (!importing || preview != null) AppFieldRow(label: tr(importing
            ? (useRecovery ? 'bundle.useRecovery' : 'bundle.sourcePassword') : 'vault.vaultOverview.text.item19'),
            child: TextField(controller: password, enabled: !busy, obscureText: true,
              autocorrect: false, enableSuggestions: false, onChanged: (_) => setState(() {}))),
        ] else ...[
          const LText('vaultTools.maintenance.completed'),
          SelectableText(result),
          if (importing) const LText('bundle.restoredHelp'),
        ],
        if (warning.isNotEmpty) Padding(padding: const EdgeInsets.only(top: 12), child: AppNotice(warning)),
        if (error.isNotEmpty) Padding(padding: const EdgeInsets.only(top: 12), child: Text(error,
          style: TextStyle(color: Theme.of(context).colorScheme.error))),
      ]))),
    actions: [
      TextButton(onPressed: busy ? null : () => Navigator.pop(context), child: const LText('common.close')),
      if (result.isEmpty) FilledButton(onPressed: busy || password.text.isEmpty || (importing && preview == null) ? null : submit,
        child: LText(importing ? 'bundle.chooseTarget' : 'bundle.export')),
      if (importing && result.isNotEmpty) FilledButton(onPressed: busy ? null : openRestored,
        child: const LText('bundle.openRestored')),
    ],
  ));
}
