import 'dart:async';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'agent_bridge.dart';
import 'app_ui.dart';
import 'credential_confirm.dart';
import 'touch_id_gate.dart';

List<String> sshGitRules(TextEditingController controller) => controller.text.split('\n').map((v) => v.trim()).where((v) => v.isNotEmpty).toList();

Future<List<String>> normalizeGitTrustRepositories(List<String> repositories) async {
  final result = await AgentBridge.manage({'action': 'ssh_git_trust_normalize', 'repositories': repositories});
  return (result['repositories'] as List).cast<String>();
}

Future<List<String>?> chooseSshGitTrustRules(BuildContext context, List<String> repositories) async {
  final normalized = await AgentBridge.manage({'action': 'ssh_git_trust_normalize', 'repositories': repositories});
  final existing = (normalized['rules'] as List).cast<String>().toSet();
  final result = await AgentBridge.manage({'action': 'ssh_git_trust_candidates'});
  if (!context.mounted) return null;
  final candidates = (result['items'] as List).map((item) => Map<String, dynamic>.from(item as Map)).toList();
  final selected = <String>{};
  var query = '';
  return showDialog<List<String>>(
    context: context,
    builder: (ctx) => StatefulBuilder(builder: (ctx, update) {
      final visible = candidates.where((item) => '${item['rule']} ${(item['labels'] as List).join(' ')}'.toLowerCase().contains(query)).toList();
      return AlertDialog(
        title: const LText('ssh.git.trust.chooseTitle'),
        content: SizedBox(width: appEditDialogWidth(ctx), height: MediaQuery.sizeOf(ctx).height * .5,
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            const LText('ssh.git.trust.chooseHelp'),
            const SizedBox(height: 12),
            TextField(decoration: InputDecoration(hintText: tr('links.search'), prefixIcon: const Icon(Icons.search)),
              onChanged: (value) => update(() => query = value.trim().toLowerCase())),
            const SizedBox(height: 8),
            LText('ssh.git.trust.pendingCount', args: {'count': selected.length}),
            Expanded(child: visible.isEmpty
              ? Center(child: LText(candidates.isEmpty ? 'ssh.git.trust.noOrigins' : 'links.noMatches'))
              : ListView.builder(itemCount: visible.length, itemBuilder: (_, index) {
                  final item = visible[index];
                  final rule = item['rule'] as String;
                  final added = existing.contains(rule);
                  return CheckboxListTile(contentPadding: EdgeInsets.zero,
                    value: added || selected.contains(rule),
                    title: Text(rule),
                    subtitle: Text([if (added) tr('ssh.git.trust.alreadyAdded'), (item['labels'] as List).join('、')].join('\n')),
                    onChanged: added ? null : (checked) => update(() {
                      if (checked == true) { selected.add(rule); } else { selected.remove(rule); }
                    }),
                  );
                })),
          ])),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const LText('common.cancel')),
          FilledButton(onPressed: selected.isEmpty ? null : () => Navigator.pop(ctx, selected.toList()), child: const LText('ssh.git.trust.addSelected')),
        ],
      );
    }),
  );
}

class SshGitRulesField extends StatefulWidget {
  const SshGitRulesField({super.key, required this.controller, this.enabled = true});
  final TextEditingController controller;
  final bool enabled;
  @override
  State<SshGitRulesField> createState() => _SshGitRulesFieldState();
}

class _SshGitRulesFieldState extends State<SshGitRulesField> {
  final target = TextEditingController();
  Timer? timer;
  int generation = 0;
  String error = '';
  List<String> normalized = [];
  bool? matches;
  @override
  void initState() { super.initState(); widget.controller.addListener(changed); changed(); }
  void changed() {
    timer?.cancel(); final epoch = ++generation;
    timer = Timer(const Duration(milliseconds: 300), () async {
      try {
        final value = await AgentBridge.manage({'action': 'ssh_git_rules_test', 'rules': sshGitRules(widget.controller), 'target': target.text});
        if (mounted && epoch == generation) setState(() { normalized = (value['rules'] as List).cast<String>(); matches = value['matches'] as bool?; error = ''; });
      } catch (e) { if (mounted && epoch == generation) setState(() { error = e is AgentException ? e.message.replaceFirst('invalid format: ', '') : 'common.operationFailed'; matches = null; normalized = []; }); }
    });
  }
  @override
  void dispose() { ++generation; timer?.cancel(); widget.controller.removeListener(changed); target.dispose(); super.dispose(); }
  @override
  Widget build(BuildContext context) => Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    AppFieldRow(label: tr('ssh.git.rules'), help: tr('ssh.git.rulesHelp'), child: TextField(controller: widget.controller, enabled: widget.enabled,
      minLines: 2, maxLines: 5, decoration: InputDecoration(hintText: tr('ssh.git.rulesHint')))),
    if (normalized.isNotEmpty) Padding(padding: const EdgeInsets.symmetric(vertical: 8), child: SelectableText(tr('ssh.git.normalized', args: {'rules': normalized.join('\n')}))),
    AppFieldRow(label: tr('ssh.git.testTarget'), child: TextField(controller: target, enabled: widget.enabled,
      decoration: InputDecoration(hintText: tr('ssh.git.testHint')), onChanged: (_) => changed())),
    if (matches != null) LText(matches! ? 'ssh.git.matches' : 'ssh.git.noMatch'),
    if (error.isNotEmpty) LText(error, style: TextStyle(color: Theme.of(context).colorScheme.error)),
  ]);
}

Future<bool> _bindGitRepository(
  BuildContext context,
  String directory, {
  String? initialRemote,
  String? initialKey,
}) async {
  final preview = await AgentBridge.manage({'action': 'ssh_git_identity_preview', 'directory': directory});
  if (!context.mounted) return false;
  final remotes = (preview['remotes'] as List).cast<String>();
  final keys = <String, Map<String, dynamic>>{};
  for (final raw in preview['keys'] as List) {
    final key = Map<String, dynamic>.from(raw as Map);
    keys[key['id'] as String] = key;
  }
  final current = preview['current'] as Map;
  final identities = {current['author'], current['committer']}.whereType<String>();
  String? remote = remotes.contains(initialRemote) ? initialRemote : remotes.length == 1 ? remotes.single : null;
  String? keyId = keys.containsKey(initialKey) ? initialKey : keys.length == 1 ? keys.keys.single : null;
  var saving = false;
  var error = '';
  final result = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => StatefulBuilder(builder: (ctx, update) {
      final identity = keys[keyId]?['identity'] as Map?;
      final name = identity?['name'] as String? ?? '';
      final email = identity?['email'] as String? ?? '';
      return PopScope(
        canPop: !saving,
        child: AlertDialog(
          title: const LText('ssh.git.identity.bind'),
          content: SizedBox(
            width: appEditDialogWidth(ctx),
            child: SingleChildScrollView(
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text(directory),
                const SizedBox(height: 12),
                AppFieldRow(
                  label: tr('ssh.git.identity.remoteLabel'),
                  child: DropdownButtonFormField<String>(
                    initialValue: remote, isExpanded: true,
                    items: [for (final item in remotes) DropdownMenuItem(value: item, child: Text(item))],
                    onChanged: saving ? null : (value) => update(() => remote = value),
                  ),
                ),
                AppFieldRow(
                  label: tr('ssh.git.identity.keyLabel'),
                  child: DropdownButtonFormField<String>(
                    initialValue: keyId, isExpanded: true,
                    items: [for (final entry in keys.entries)
                      DropdownMenuItem(value: entry.key, child: Text(entry.value['label'].toString()))],
                    onChanged: saving ? null : (value) => update(() => keyId = value),
                  ),
                ),
                const LText('ssh.git.identity.current'),
                Text(identities.isEmpty ? tr('common.unknown') : identities.join('\n')),
                const SizedBox(height: 8),
                const LText('ssh.git.identity.next'),
                if (keyId != null)
                  Text(name.isEmpty || email.isEmpty ? tr('ssh.git.identity.unset') : '$name <$email>'),
                if (preview['shared'] == true) const LText('ssh.git.identity.shared'),
                if (error.isNotEmpty) LText(error),
              ]),
            ),
          ),
          actions: [
            TextButton(onPressed: saving ? null : () => Navigator.pop(ctx), child: const LText('common.cancel')),
            FilledButton(
              onPressed: saving || remote == null || keyId == null ? null : () async {
                update(() { saving = true; error = ''; });
                try {
                  if (!await requireTouchId(ctx, reason: tr('ssh.git.identity.bind'), confirmed: true) || !ctx.mounted) return;
                  await AgentBridge.manage({
                    'action': 'ssh_git_identity_bind',
                    'directory': directory,
                    'remote': remote,
                    'key_id': keyId,
                    'config_revision': preview['config_revision'],
                    'expected_identity': identity,
                  });
                  if (ctx.mounted) Navigator.pop(ctx, true);
                } catch (e) {
                  error = e is AgentException ? e.message.replaceFirst('protocol error: ', '') : 'ssh.git.identity.failed';
                } finally {
                  if (ctx.mounted) update(() => saving = false);
                }
              },
              child: const LText('common.continue'),
            ),
          ],
        ),
      );
    }),
  );
  return result == true;
}

Future<void> showGitSshSettings(BuildContext context) async {
  if (!Platform.isMacOS) return;
  const channel = MethodChannel('credpivot/agent');
  var status = <String, dynamic>{};
  List bindings = [];
  String error = '';
  try {
    status = Map<String, dynamic>.from(await channel.invokeMethod<Map>('gitSshStatus') ?? {});
    bindings = (await AgentBridge.manage({'action': 'ssh_git_bindings'}))['items'] as List? ?? [];
    error = status['error']?.toString() ?? '';
  } catch (e) { error = e is AgentException ? e.message : 'ssh.git.configureFailed'; }
  if (!context.mounted) return;
  var busy = false;
  await showDialog<void>(context: context, barrierDismissible: false, builder: (ctx) => StatefulBuilder(builder: (ctx, update) => PopScope(
    canPop: !busy, child: AlertDialog(title: const LText('ssh.git.settings'), content: SizedBox(width: appEditDialogWidth(ctx),
      height: MediaQuery.sizeOf(ctx).height * .6, child: ListView(children: [
        AppPanel(title: 'ssh.git.integrationSection', subtitle: 'ssh.git.integrationHelp', icon: Icons.settings_ethernet,
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        LText(status['enabled'] != true ? 'ssh.git.disabled'
            : status['helper_available'] == false ? 'ssh.git.helperUnavailable' : 'ssh.git.enabled'),
        if (status['current'] is String && (status['current'] as String).isNotEmpty) SelectableText(tr('ssh.git.current', args: {'command': status['current']})),
        if (status['backup'] is String && (status['backup'] as String).isNotEmpty) SelectableText(tr('ssh.git.backup', args: {'path': status['backup']})),
        const SizedBox(height: 12), FilledButton(onPressed: busy || (status['helper_available'] == false && status['enabled'] != true) ? null : () async {
          update(() { busy = true; error = ''; });
          try {
            final enable = status['enabled'] != true;
            if (!await confirmCredentialDanger(ctx, title: tr('ssh.git.settings'), message: tr(enable ? 'ssh.git.enableConfirm' : 'ssh.git.disableConfirm'), confirmLabel: 'common.continue')) return;
            if (!ctx.mounted || !await requireTouchId(ctx, reason: tr('ssh.git.settings'), confirmed: true)) return;
            status = Map<String, dynamic>.from(await channel.invokeMethod<Map>('gitSshConfigure', enable) ?? {});
          } catch (e) { error = e is PlatformException ? e.message ?? 'ssh.git.configureFailed' : e is AgentException ? e.message : 'ssh.git.configureFailed'; }
          finally { if (ctx.mounted) update(() => busy = false); }
        }, child: LText(status['enabled'] == true ? 'ssh.git.disable' : 'ssh.git.enable')),
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          title: const LText('ssh.git.identity.automatic'),
          subtitle: const LText('ssh.git.identity.automaticHelp'),
          value: status['automatic_identity'] == true,
          onChanged: busy || ((status['enabled'] != true || status['helper_available'] == false) && status['automatic_identity'] != true)
              ? null
              : (enabled) async {
                  update(() { busy = true; error = ''; });
                  try {
                    if (!await requireTouchId(ctx, reason: 'ssh.git.identity.automatic') || !ctx.mounted) return;
                    status = Map<String, dynamic>.from(await channel.invokeMethod<Map>(
                      'gitSshConfigureAutomaticIdentity', enabled,
                    ) ?? {});
                  } catch (e) {
                    error = e is PlatformException ? e.message ?? 'ssh.git.identity.automaticFailed'
                        : 'ssh.git.identity.automaticFailed';
                  } finally {
                    if (ctx.mounted) update(() => busy = false);
                  }
                },
        ),
        ])),
        const SizedBox(height: 16),
        AppPanel(title: 'ssh.git.bindings', subtitle: 'ssh.git.bindingsHelp', icon: Icons.key_outlined,
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Align(alignment: Alignment.centerLeft, child: OutlinedButton(
          onPressed: busy ? null : () async {
            update(() { busy = true; error = ''; });
            try {
              final directory = await AgentBridge.pickDirectory();
              if (directory == null || !ctx.mounted) return;
              if (await _bindGitRepository(ctx, directory)) {
                bindings = (await AgentBridge.manage({'action': 'ssh_git_bindings'}))['items'] as List? ?? [];
              }
            } catch (e) {
              error = e is AgentException ? e.message.replaceFirst('protocol error: ', '') : 'ssh.git.identity.failed';
            } finally {
              if (ctx.mounted) update(() => busy = false);
            }
          },
          child: const LText('ssh.git.identity.bind'),
        )),
        for (final raw in bindings) Builder(builder: (_) {
          final binding = Map<String, dynamic>.from(raw as Map);
          final workspace = binding['workspace']?.toString() ?? '';
          final isLocal = binding['scope']?.toString().startsWith('git-ssh:local:') == true;
          return ListTile(contentPadding: EdgeInsets.zero, title: Text(binding['remote']?.toString() ?? ''),
            subtitle: Text([binding['label']?.toString() ?? tr('ssh.git.missingKey'),
              tr(isLocal ? 'ssh.git.source.localMemory' : 'ssh.git.source.remoteMemory'),
              workspace,
              if (binding['reselect'] == true) tr('ssh.git.rechoosePending')].where((v) => v.isNotEmpty).join('\n')),
            trailing: PopupMenuButton<String>(enabled: !busy, onSelected: (action) async {
              update(() { busy = true; error = ''; });
              try {
                if (action == 'bind') {
                  if (!await _bindGitRepository(ctx, workspace,
                    initialRemote: binding['remote'] as String?, initialKey: binding['key_id'] as String?)) {
                    return;
                  }
                } else {
                  if (!await confirmCredentialDanger(ctx, title: tr(action == 'ssh_git_rechoose' ? 'ssh.git.rechoose' : 'ssh.git.forget'),
                    message: tr(action == 'ssh_git_rechoose' ? 'ssh.git.rechooseConfirm' : 'ssh.git.forgetConfirm'), confirmLabel: 'common.continue')) {
                    return;
                  }
                  if (!ctx.mounted || !await requireTouchId(ctx, reason: tr(action == 'ssh_git_rechoose' ? 'ssh.git.rechoose' : 'ssh.git.forget'), confirmed: true)) return;
                  final result = await AgentBridge.manage({'action': action, 'scope': binding['scope']});
                  if (action == 'ssh_git_forget' && result['config_retained'] == true) {
                    error = 'ssh.git.forgetConfigRetained';
                  }
                }
                bindings = (await AgentBridge.manage({'action': 'ssh_git_bindings'}))['items'] as List? ?? [];
              } catch (e) { error = e is AgentException ? e.message.replaceFirst('protocol error: ', '') : 'common.operationFailed'; }
              finally { if (ctx.mounted) update(() => busy = false); }
            }, itemBuilder: (_) => [
              if (isLocal && workspace.isNotEmpty) const PopupMenuItem(value: 'bind', child: LText('ssh.git.identity.bind')),
              const PopupMenuItem(value: 'ssh_git_rechoose', child: LText('ssh.git.rechoose')),
              const PopupMenuItem(value: 'ssh_git_forget', child: LText('ssh.git.forget')),
            ]));
        }),
        if (bindings.isEmpty) const LText('ssh.git.noBindings'),
        ])),
        if (error.isNotEmpty) LText(error, style: TextStyle(color: Theme.of(ctx).colorScheme.error)),
        if (busy) const LinearProgressIndicator(),
      ])), actions: [TextButton(onPressed: busy ? null : () => Navigator.pop(ctx), child: const LText('common.close'))],
  ))));
}
