import 'dart:convert';
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:qr_flutter/qr_flutter.dart';

import 'agent_bridge.dart';
import 'vault_tools.dart';
import 'google_password_import.dart';
import 'website_rules_editor.dart';
import 'link_choice.dart';
import 'totp_editor.dart';
import 'app_ui.dart';
import 'credential_confirm.dart';
import 'credential_group_ui.dart';
import 'ssh_git_ui.dart';
import 'credential_list_tile.dart';
import 'linked_refs.dart';
import 'server_login_page.dart';
import 'touch_id_gate.dart';
import 'passkeys_page.dart';
import 'credential_partitions.dart';
import 'duplicate_logins.dart';

Future<void> _showTextRevealDialog(
  BuildContext context, {
  required String title,
  required String body,
  required int session,
  bool allowCopy = true,
  bool touchIdToCopy = false,
  String touchIdCopyReason = 'credentials.showTextRevealDialog.text',
}) async {
  if (!context.mounted) return;
  await showDialog<void>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text(title),
      content: SelectableText(body),
      actions: [
        if (allowCopy)
          TextButton(
            onPressed: () async {
              try {
                if (touchIdToCopy) {
                  if (!await requireTouchId(ctx, reason: touchIdCopyReason, confirmAction: false)) return;
                }
                await AgentBridge.copyConcealed(body, session: session);
              } catch (error) { vaultMessage(ctx, error); return; }
              if (ctx.mounted) {
                ScaffoldMessenger.of(ctx).showSnackBar(
                  const SnackBar(content: LText('credentials.showTextRevealDialog.text.item2')),
                );
              }
            },
            child: const LText('common.copy'),
          ),
        FilledButton(onPressed: () => Navigator.pop(ctx), child: const LText('common.close')),
      ],
    ),
  );
}

Future<bool> showLoginEditor(BuildContext context, {Map<String, dynamic>? existing}) async {
    final isEdit = existing != null;
    final partition = existing?['partition_id']?.toString() ?? AgentBridge.activePartitionId;
    List<Map<String, dynamic>> totps = [];
    List<Map<String, dynamic>> sshKeys = [];
    List<Map<String, dynamic>> passkeys = [];
    List<Map<String, dynamic>> groups = [];
    final mfasOnOtherAccounts = <String>{};
    var mfaReady = false, sshReady = false, passkeyReady = false;
    try {
      totps = await AgentBridge.listTotp(partitionId: partition);
      final accounts = await AgentBridge.listCredentials(null, partition);
      for (final account in accounts) {
        if (account['id'] != existing?['id']) {
          mfasOnOtherAccounts.addAll((account['linked_mfa_ids'] as List? ?? []).map((id) => id.toString()));
        }
      }
      mfaReady = true;
    } on AgentException catch (e) {
      if (context.mounted) vaultMessage(context, e);
    }
    try {
      sshKeys = await AgentBridge.listSshKeys(partitionId: partition);
      sshReady = true;
    } on AgentException catch (e) {
      if (context.mounted) vaultMessage(context, e);
    }
    try {
      final listed = AgentBridge.payloadOf(await AgentBridge.request({'type': 'passkey_list'}, partitionId: partition));
      passkeys = (listed['items'] as List? ?? []).map((row) => Map<String, dynamic>.from(row as Map)).toList();
      passkeyReady = true;
    } on AgentException catch (e) {
      if (context.mounted) vaultMessage(context, e);
    }
    try {
      groups = await loadCredentialGroups('login', partitionId: partition);
    } on AgentException catch (e) {
      if (context.mounted) vaultMessage(context, e);
      return false;
    }
    List<Map<String, dynamic>> websiteRules = [];
    var websiteMatchingEnabled = true;
    List<String> linkedMfaIds = [];
    List<String> linkedSshKeyIds = [];
    List<String> linkedPasskeyIds = [];
    var passwordActiveSince = DateTime.now().millisecondsSinceEpoch;
    if (isEdit) {
      try {
        final result = await AgentBridge.manage({'action': 'login_website_rules', 'credential_id': existing['id']});
        websiteRules = (result['rules'] as List).map((row) => Map<String, dynamic>.from(row as Map)).toList();
        websiteMatchingEnabled = result['website_matching_enabled'] != false;
        linkedMfaIds = (result['linked_mfa_ids'] as List? ?? []).cast<String>();
        linkedSshKeyIds = (result['linked_ssh_key_ids'] as List? ?? []).cast<String>();
        if (passkeyReady) {
          linkedPasskeyIds = passkeys.where((passkey) => (passkey['linked_logins'] as List? ?? [])
              .any((login) => login is Map && login['id'] == existing['id'])).map((passkey) => passkey['credential_id'].toString()).toList();
        }
      } on AgentException catch (e) {
        if (context.mounted) vaultMessage(context, e);
        return false;
      }
    }
    if (!context.mounted) return false;
    var validating = false;
    var closing = false;
    var formError = '';
    ModalRoute<bool>? dialogRoute;
    final nameCtl = TextEditingController(text: existing?['display_name']?.toString() ?? '');
    final userCtl = TextEditingController(text: existing?['username']?.toString() ?? '');
    final passCtl = TextEditingController();
    final rawGroupId = existing?['group_id'] as String?;
    var groupId = dropdownValueIfPresent(rawGroupId, groups);
    final rawTotp = existing?['linked_totp_id'] as String?;
    final linkedTotp = dropdownValueIfPresent(rawTotp, totps);
    String snapshot() => jsonEncode([nameCtl.text,userCtl.text,passCtl.text,groupId,websiteRules,websiteMatchingEnabled,linkedMfaIds,linkedSshKeyIds,linkedPasskeyIds,passwordActiveSince]);
    final initialSnapshot = snapshot();
    var confirmingDiscard = false;
    Future<void> cancel(BuildContext ctx) async {
      if (validating || closing || confirmingDiscard) return;
      confirmingDiscard = true;
      try {
        if (snapshot() != initialSnapshot && !await confirmDiscardChanges(ctx)) return;
        if (ctx.mounted) { closing = true; Navigator.pop(ctx, false); }
      } finally { confirmingDiscard = false; }
    }
    final ok = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) {
        dialogRoute ??= ModalRoute.of<bool>(ctx);
        return StatefulBuilder(
        builder: (ctx, setLocal) => PopScope(canPop: false, onPopInvokedWithResult: (didPop, _) { if (!didPop) cancel(ctx); }, child: AppEditDialog(
        title: LText(isEdit ? tr('credentials.cancel.text') : tr('credentials.cancel.text.item2')),
        content: SizedBox(width: appEditDialogWidth(ctx), child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: appFormFields([
              AppFieldRow(label: tr('common.name'), child: TextField(
                controller: nameCtl,
                enabled: !validating,
                decoration: InputDecoration(hintText: tr('credentials.cancel.text.item3')),
              )),
              AppFieldRow(label: tr('common.group'), child: DropdownButtonFormField<String?>(
                isExpanded: true,
                value: groupId,
                decoration: InputDecoration(),
                items: [
                  const DropdownMenuItem(value: null, child: LText('common.ungroupedOption')),
                  ...groups.map(
                    (g) => DropdownMenuItem(
                      value: g['id'] as String,
                      child: Text(
                        credentialGroupLabel(g),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ),
                ],
                onChanged: validating ? null : (v) => setLocal(() => groupId = v),
              )),
              AppFieldRow(label: tr('common.username'), child: TextField(enabled: !validating, controller: userCtl, decoration: InputDecoration())),
              AppFieldRow(label: tr(isEdit ? tr('credentials.cancel.text.item4') : tr('common.password')), help: isEdit ? tr('credentials.cancel.text.item5') : null, child: TextField(
                controller: passCtl,
                enabled: !validating,
                obscureText: true,
                decoration: InputDecoration(suffixIcon: IconButton(tooltip: tr('credentials.cancel.text.item6'), icon: const Icon(Icons.auto_awesome), onPressed: validating ? null : () async {
                    final generated = await generatePasswordDialog(ctx);
                    if (ctx.mounted && !closing && generated != null) passCtl.text = generated;
                  })),
              )),
              if (!isEdit) PasswordActiveDateField(value: passwordActiveSince, enabled: !validating,
                onChanged: (v) => setLocal(() => passwordActiveSince = v)),
              WebsiteRulesEditor(rules: websiteRules, enabled: !validating, matchingEnabled: websiteMatchingEnabled,
                onMatchingChanged: (value) => setLocal(() { websiteMatchingEnabled = value; formError = ''; }),
                onChanged: () {
                  // 规则组件会自行更新；只有清除表单错误才需要重建整个编辑窗口。
                  if (formError.isNotEmpty) setLocal(() => formError = '');
                }),
              LinkChoice(
                title: tr('mfa.links.add'),
                buttonLabel: tr('mfa.links.add'),
                linkedIds: linkedMfaIds,
                enabled: !validating && mfaReady,
                options: [
                  for (final mfa in totps)
                    if (!mfasOnOtherAccounts.contains(mfa['id']?.toString()))
                      LinkOption(
                        mfa['id'].toString(),
                        mfa['issuer']?.toString().isNotEmpty == true ? mfa['issuer'].toString() : tr('mfaLinks.chooseMfa.text.item2'),
                        mfa['account']?.toString() ?? ''),
                ],
                onChanged: () => setLocal(() {}),
              ),
              if (!mfaReady) AppNotice(tr('links.loadFailed')),
              const SizedBox(height: 16),
              LinkChoice(
                title: tr('credentials.ssh.title'),
                buttonLabel: tr('ssh.links.add'),
                linkedIds: linkedSshKeyIds,
                enabled: !validating && sshReady,
                options: [
                  for (final key in sshKeys) LinkOption(key['id'].toString(), key['label']?.toString() ?? 'SSH',
                    key['public_openssh']?.toString() ?? ''),
                ],
                onChanged: () => setLocal(() {}),
              ),
              if (!sshReady) AppNotice(tr('links.loadFailed')),
              const SizedBox(height: 16),
              LinkChoice(
                title: tr('credentials.passkey.title'),
                buttonLabel: tr('passkey.links.add'),
                linkedIds: linkedPasskeyIds,
                enabled: !validating && passkeyReady,
                options: [
                  for (final passkey in passkeys)
                    if (!(passkey['linked_logins'] as List? ?? []).any((login) => login is Map && login['id'] != existing?['id'] && (login['id']?.toString() ?? '').isNotEmpty))
                      LinkOption(passkey['credential_id'].toString(), passkey['rp_id']?.toString() ?? '', passkey['username']?.toString() ?? ''),
                ],
                onChanged: () => setLocal(() {}),
              ),
              if (!passkeyReady) AppNotice(tr('links.loadFailed')),
              if (formError.isNotEmpty) Text(formError, style: TextStyle(color: Theme.of(ctx).colorScheme.error)),
            ]),
          ),
        )),
        actions: [
          TextButton(onPressed: validating || closing ? null : () => cancel(ctx), child: const LText('common.cancel')),
          FilledButton(onPressed: validating || closing ? null : () async {
            if (validating || closing) return;
            setLocal(() { validating = true; formError = ''; });
            try {
              final validationError = await websiteRulesError(websiteRules, matchingEnabled: websiteMatchingEnabled);
              if (!ctx.mounted) return;
              if (validationError == null) {
                if (isEdit && !await requireTouchId(ctx, reason: tr('credentials.cancel.reason'))) return;
                final origin = websiteRules.isEmpty ? '' : websiteRules.first['uri'].toString().trim();
                final user = userCtl.text.trim();
                final displayName = nameCtl.text.trim();
                final Map<String, dynamic> saved;
                if (isEdit) {
                  saved = await AgentBridge.updateLogin(
                    credentialId: existing['id'] as String,
                    expectedRevision: existing['current_revision'] as String,
                    origin: origin,
                    websiteRules: websiteRules,
                    websiteMatchingEnabled: websiteMatchingEnabled,
                    linkedMfaIds: mfaReady ? linkedMfaIds : null,
                    linkedSshKeyIds: sshReady ? linkedSshKeyIds : null,
                    linkedPasskeyIds: passkeyReady ? linkedPasskeyIds : null,
                    username: user,
                    displayName: displayName,
                    groupId: groupId,
                    connectionHost: existing['connection_host']?.toString() ?? '',
                    linkedTotpId: linkedTotp,
                    password: passCtl.text.isEmpty ? null : passCtl.text,
                  );
                } else {
                  saved = await AgentBridge.createLogin(
                    partitionId: partition,
                    origin: origin,
                    websiteRules: websiteRules,
                    websiteMatchingEnabled: websiteMatchingEnabled,
                    linkedMfaIds: mfaReady ? linkedMfaIds : null,
                    linkedSshKeyIds: sshReady ? linkedSshKeyIds : null,
                    linkedPasskeyIds: passkeyReady ? linkedPasskeyIds : null,
                    username: user,
                    password: passCtl.text,
                    passwordActiveSinceMs: passwordActiveSince,
                    displayName: displayName,
                    groupId: groupId,
                    linkedTotpId: linkedTotp,
                  );
                }
                if (ctx.mounted && !closing) {
                  if (saved['git_identity_update_pending'] == true) {
                    ScaffoldMessenger.maybeOf(ctx)?.showSnackBar(
                      const SnackBar(content: LText('ssh.git.identity.updatePending')),
                    );
                  }
                  closing = true;
                  Navigator.pop(ctx, true);
                }
                return;
              }
              setLocal(() => formError = validationError);
            } catch (e) {
              if (ctx.mounted && !closing) setLocal(() => formError = e is AgentException ? e.message : tr('common.saveFailed'));
            } finally {
              if (ctx.mounted && !closing) setLocal(() => validating = false);
            }
          }, child: LText(validating ? tr('common.saving') : tr('common.save'))),
        ],
      )),
        );
      },
    );
    // pop 的结果早于退出动画；待路由移除后再释放仍被输入框使用的控制器。
    await dialogRoute?.completed;
    for (final controller in [nameCtl, userCtl, passCtl]) { controller.dispose(); }
    return ok == true;
  }


/// 凭据 Tab：登录 / MFA / SSH 分栏，均可手动添加。
class CredentialsTab extends StatelessWidget {
  const CredentialsTab({super.key, required this.unlocked, this.onUnlock, this.mobile = false});

  final bool unlocked;
  final VoidCallback? onUnlock;
  final bool mobile;

  @override
  Widget build(BuildContext context) {
    if (!unlocked) {
      return AppEmptyState(
        icon: Icons.lock_outline_rounded,
        title: tr('credentials.build.title'),
        message: tr('credentials.build.message'),
        action: FilledButton.icon(
            onPressed: onUnlock,
            icon: const Icon(Icons.lock_open_rounded),
            label: const LText('common.unlockFirst')),
      );
    }
    return DefaultTabController(
      length: mobile ? 5 : 7,
      child: Column(
        children: [
          Padding(
            padding: EdgeInsets.symmetric(horizontal: mobile ? 16 : 24),
            child: Row(children: [
              Expanded(child: Container(
                margin: mobile ? const EdgeInsets.only(bottom: 4) : const EdgeInsets.symmetric(vertical: 4),
                padding: const EdgeInsets.all(4),
                decoration: BoxDecoration(
                  color: AppColors.sidebar,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: TabBar(
                  dividerHeight: mobile ? 0 : 1,
                  isScrollable: true,
                  tabAlignment: TabAlignment.start,
                  splashBorderRadius: const BorderRadius.all(Radius.circular(9)),
                  tabs: [
                    const Tab(child: LText('credentials.login.title')),
                    const Tab(child: LText('MFA / TOTP')),
                    if (!mobile) const Tab(child: LText('credentials.ssh.title')),
                    if (!mobile) const Tab(child: LText('credentials.server.title')),
                    const Tab(child: LText('credentials.passkey.title')),
                    const Tab(child: LText('credentials.tools.title')),
                    const Tab(child: LText('credentials.trash.title')),
                  ],
                ),
              )),
              PopupMenuButton<String>(
                tooltip: tr('partitions.move'),
                onSelected: (_) => showPartitionMigration(context, AgentBridge.activePartitionId),
                itemBuilder: (_) => const [
                  PopupMenuItem(value: 'migrate', child: LText('partitions.move')),
                ],
              ),
            ]),
          ),
          Expanded(
            child: TabBarView(
              children: [
                _LoginPasswordPanel(),
                _TotpPanel(),
                if (!mobile) _SshKeysPanel(),
                if (!mobile) const ServerLoginPanel(),
                const PasskeysPanel(),
                const VaultToolsPanel(),
                const VaultToolsPanel(trashOnly: true),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _LoginPasswordPanel extends StatefulWidget {
  const _LoginPasswordPanel({this.initialSelection});
  final Map<String, dynamic>? initialSelection;

  @override
  State<_LoginPasswordPanel> createState() => _LoginPasswordPanelState();
}

class _LoginPasswordPanelState extends State<_LoginPasswordPanel> {
  final _search = TextEditingController();
  Timer? _searchDebounce;
  List<Map<String, dynamic>> _items = [];
  List<Map<String, dynamic>> _groups = [];
  List<Map<String, dynamic>> _passkeys = [];
  List<Map<String, dynamic>> _totps = [];
  List<Map<String, dynamic>> _sshKeys = [];
  bool _accountLinksUnavailable = false;
  Map<String, dynamic>? _passkeySites;
  bool _passkeysUnavailable = false;
  String? _filterGroupId;
  Map<String, dynamic>? _selected;
  String _status = '';
  bool _busy = false;
  int _refreshGeneration = 0;
  Future<void>? _refreshFlight;
  bool _refreshPending = false;

  void _onVaultChanged() { if (mounted) _refresh(); }

  @override
  void initState() {
    super.initState();
    _selected = widget.initialSelection;
    AgentBridge.vaultChanges.addListener(_onVaultChanged);
    _refresh();
  }

  @override
  void dispose() {
    AgentBridge.vaultChanges.removeListener(_onVaultChanged);
    _search.dispose();
    _searchDebounce?.cancel();
    super.dispose();
  }

  Future<void> _refresh() {
    _searchDebounce?.cancel();
    if (!mounted) return Future<void>.value();
    ++_refreshGeneration;
    _refreshPending = true;
    return _refreshFlight ??= _drainRefreshes();
  }

  Future<void> _drainRefreshes() async {
    try {
      // 重叠通知只保留一次最新刷新，不能让旧目录查询与新查询同时累积。
      while (mounted && _refreshPending) {
        _refreshPending = false;
        await _refreshOnce(_refreshGeneration);
      }
    } finally {
      _refreshFlight = null;
    }
  }

  Future<void> _refreshOnce(int generation) async {
    bool current() => mounted && generation == _refreshGeneration;
    setState(() => _busy = true);
    try {
      final q = _search.text.trim();
      final partition = AgentBridge.activePartitionId;
      final items = await AgentBridge.listCredentials(q.isEmpty ? null : q, partition, current);
      if (!current()) return;
      final groups = await loadCredentialGroups('login', partitionId: partition);
      if (!current()) return;
      List<Map<String, dynamic>> totps = [];
      List<Map<String, dynamic>> sshKeys = [];
      var catalogsUnavailable = false;
      try { totps = await AgentBridge.listTotp(partitionId: partition); }
      catch (_) { catalogsUnavailable = true; }
      if (!current()) return;
      try { sshKeys = await AgentBridge.listSshKeys(partitionId: partition); }
      catch (_) { catalogsUnavailable = true; }
      if (!current()) return;
      List<Map<String, dynamic>> passkeys = [];
      var passkeysUnavailable = false;
      try {
        final response = AgentBridge.payloadOf(await AgentBridge.request({'type': 'passkey_list'}, partitionId: partition));
        if (!current()) return;
        passkeys = (response['items'] as List? ?? []).map((row) => Map<String, dynamic>.from(row as Map)).toList();
      } catch (_) { passkeysUnavailable = true; }
      if (!current()) return;
      final sites = await AgentBridge.passkeySites();
      if (!current()) return;
      final selectedId = _selected?['id']?.toString();
      setState(() {
        _items = items;
        _groups = groups;
        _totps = totps;
        _sshKeys = sshKeys;
        _passkeys = passkeys;
        _passkeySites = sites;
        _passkeysUnavailable = passkeysUnavailable;
        // 刷新后使用当前版本，避免连续编辑仍携带上一次的 revision。
        _selected = null;
        for (final row in _items) {
          if (row['id']?.toString() == selectedId) {
            _selected = row;
            break;
          }
        }
        if (_selected == null && widget.initialSelection != null && selectedId != null) {
          _selected = widget.initialSelection;
        }
        _accountLinksUnavailable = catalogsUnavailable;
        _filterGroupId = dropdownValueIfPresent(_filterGroupId, _groups);
        _status = '';
        _busy = false;
      });
    } on AgentException catch (e) {
      if (mounted && generation == _refreshGeneration) {
        setState(() {
          _status = AgentBridge.friendlyMessage(e);
          _busy = false;
        });
      }
    } catch (_) {
      if (mounted && generation == _refreshGeneration) setState(() => _busy = false);
    }
  }

  Future<void> _addOrEdit({Map<String, dynamic>? existing}) async {
    if (await showLoginEditor(context, existing: existing) && mounted) await _refresh();
  }

  Future<void> _copyPassword(String id) async {
    try {
      final session = await AgentBridge.clipboardSession();
      if (!mounted || !await requireTouchId(context, reason: tr('server.copyPassword.reason'), confirmAction: false)) return;
      final detail = await AgentBridge.getCredential(id);
      await AgentBridge.copyConcealed(detail['password'] as String? ?? '', session: session);
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: LText('server.copyPassword.text.item2')));
      }
    } catch (error) { vaultMessage(context, error); }
  }

  Future<void> _deleteLogin(bool withLinks) async {
    final login = _selected;
    final itemId = login?['item_id']?.toString();
    if (login == null || itemId == null) return;
    final title = login['title']?.toString() ?? login['origin']?.toString() ?? '';
    if (!withLinks) {
      if (!await confirmCredentialDanger(context, title: tr('credentials.build.title.item6'), message: tr('credentials.login.deleteConfirmation', args: {'title': title}))) return;
      if (!mounted || !await requireTouchId(context, reason: tr('credentials.build.title.item6'), confirmed: true)) return;
      await AgentBridge.trashCredential(itemId);
    } else {
      Map<String, dynamic> preview;
      try {
        preview = await AgentBridge.manage({'action': 'login_delete_preview', 'item_id': itemId});
      } catch (error) { vaultMessage(context, error); return; }
      if (!mounted) return;
      final items = (preview['items'] as List? ?? []).map((row) => Map<String, dynamic>.from(row as Map)).toList();
      final chosen = <String>{};
      final ok = await showDialog<bool>(context: context, builder: (ctx) => StatefulBuilder(builder: (ctx, setLocal) => AlertDialog(
        title: const Text('删除账户及勾选的关联内容'),
        content: SizedBox(width: appEditDialogWidth(ctx), child: SingleChildScrollView(child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Text('将删除账户「$title」。勾选的关联内容一起删除，没勾的只解除关联。'),
          const SizedBox(height: 8),
          if (items.isEmpty) const Text('这个账户没有直接关联的 MFA、SSH 密钥或通行密钥。'),
          for (final item in items)
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              value: chosen.contains(item['item_id']),
              title: Text(item['title']?.toString() ?? ''),
              subtitle: Text([
                item['kind'] == 'mfa' ? 'MFA' : item['kind'] == 'ssh_key' ? 'SSH 密钥' : '通行密钥',
                if ((item['other_accounts'] as List?)?.isNotEmpty == true)
                  '其他账户也在使用：${(item['other_accounts'] as List).join('、')}',
              ].join(' · ')),
              onChanged: (value) => setLocal(() {
                final id = item['item_id'].toString();
                if (value == true) { chosen.add(id); } else { chosen.remove(id); }
              }),
            ),
        ]))),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const LText('common.cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const LText('common.delete')),
        ],
      )));
      if (ok != true || !mounted) return;
      if (!await requireTouchId(context, reason: '删除账户及勾选的关联内容', confirmed: true)) return;
      await AgentBridge.manage({'action': 'login_delete_apply', 'item_id': itemId, 'also': chosen.toList()});
    }
    _selected = null;
    await _refresh();
    if (mounted && widget.initialSelection != null && ModalRoute.of(context)?.isCurrent == true) Navigator.pop(context);
  }

  Future<void> _select(Map<String, dynamic> row) async {
    if (defaultTargetPlatform == TargetPlatform.android) {
      await showCredentialDetailSheet(context, _LoginPasswordPanel(initialSelection: row));
      if (mounted) await _refresh();
      return;
    }
    setState(() {
      _selected = row;
    });
  }

  @override
  Widget build(BuildContext context) {
    final visibleItems = _items
        .where((row) =>
            _filterGroupId == null || row['group_id'] == _filterGroupId)
        .toList();
    final selectedLoginId = _selected?['id']?.toString();
    final linkedPasskeys = _passkeys.where((passkey) =>
        (passkey['linked_logins'] as List? ?? []).any((login) =>
            login is Map && login['id']?.toString() == selectedLoginId)).toList();
    final mfaIds = (_selected?['linked_mfa_ids'] as List? ?? []).map((id) => id.toString()).toSet();
    final sshIds = (_selected?['linked_ssh_key_ids'] as List? ?? []).map((id) => id.toString()).toSet();
    final linkedMfas = _totps.where((mfa) => mfaIds.contains(mfa['id']?.toString())).toList();
    final linkedKeys = _sshKeys.where((key) => sshIds.contains(key['id']?.toString())).toList();
    void selectGroup(String? value) => setState(() {
      _filterGroupId = value;
      _selected = null;
    });
    Future<void> manageGroups() async {
      await showManageGroupsDialog(context, 'login');
      if (mounted) await _refresh();
    }
    final emptyState = AppEmptyState(
      icon: Icons.key_outlined,
      title: tr('credentials.build.title.item2'),
      message: tr('credentials.build.message.item2'),
    );
    return CredentialPanel(
      detailsOnly: widget.initialSelection != null,
      detailNotice: _status.isEmpty ? null : AppNotice(_status),
      header: [
        if (_status.isNotEmpty) AppNotice(_status),
      ],
      body: CredentialWorkspace(
        detailsOnly: widget.initialSelection != null,
          list: buildGroupedList(
                  scope: 'login',
                  groups: _groups,
                  items: visibleItems,
                  emptyState: emptyState,
                  toolbar: CredentialListToolbar(
                    selectedGroupId: _filterGroupId,
                    onGroupChanged: selectGroup,
                    search: _search,
                    searchHint: 'credentials.build.text.item2',
                    onSearchChanged: (_) {
                      _searchDebounce?.cancel();
                      ++_refreshGeneration;
                      _refreshPending = false;
                      _searchDebounce = Timer(const Duration(milliseconds: 250), _refresh);
                    },
                    onSearchSubmitted: (_) => _refresh(),
                    onClearSearch: _refresh,
                    addLabel: 'credentials.build.text',
                    onAdd: _busy ? null : () => _addOrEdit(),
                    actions: {
                      'duplicates.title': _busy ? null : () => showDuplicateLogins(context),
                      if (defaultTargetPlatform == TargetPlatform.android) 'import.google.action': _busy ? null : () async {
                        if (await importGooglePasswords(context) && mounted) await _refresh();
                      },
                      'passkey.build.text': _busy ? null : _refresh,
                      'groups.showManageGroupsDialog.text': manageGroups,
                    },
                  ),
                  tileBuilder: (row) {
                    final dn = row['display_name']?.toString() ?? '';
                    return selectableCredentialTile(
                      context: context,
                      selected: _selected?['id'] == row['id'],
                      title: Text(dn.isNotEmpty
                          ? dn
                          : (row['title']?.toString() ??
                              row['origin']?.toString() ??
                              '')),
                      subtitle: LText('${row['origin']} · ${row['username']}'),
                      onTap: () => _select(row),
                    );
                  },
                ),
          detail: _selected == null
              ? null
              : CredentialDetails(
                  title:
                      _selected!['display_name']?.toString().isNotEmpty == true
                          ? _selected!['display_name'].toString()
                          : (_selected!['title']?.toString() ??
                              _selected!['origin']?.toString() ??
                              tr('credentials.build.text.item3')),
                  fields: {
                    tr('common.website'): _selected!['origin']?.toString() ?? '',
                    tr('common.username'): _selected!['username']?.toString() ?? '',
                    tr('common.password'): '••••••••',
                    'MFA / TOTP': _accountLinksUnavailable ? tr('links.loadFailed')
                        : linkedMfas.isEmpty ? tr('common.notLinked')
                        : linkedMfas.map((mfa) => '${mfa['issuer'] ?? ''} · ${mfa['account'] ?? ''}').join('\n'),
                    tr('credentials.ssh.title'): _accountLinksUnavailable ? tr('links.loadFailed')
                        : linkedKeys.isEmpty ? tr('common.notLinked')
                        : linkedKeys.map((key) => key['label']?.toString() ?? '').join('\n'),
                    tr('credentials.passkey.title'): _passkeysUnavailable ? tr('passkey.links.loadFailed')
                        : linkedPasskeys.isEmpty ? tr('common.notLinked')
                        : linkedPasskeys.map((passkey) => '${passkey['rp_id']} · ${passkey['username']} · ${AgentBridge.passkeySiteLabel(_passkeySites, passkey['rp_id'])}').join('\n'),
                    tr('credentials.build.text.item4'): vaultDate(_selected!['password_active_since_ms'])
                  },
                  copyableFields: {tr('common.website')},
                ),
          actions: _selected == null
                ? null
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      CredentialActionSection(
                        title: tr('credentials.build.title.item3'),
                        children: [
                          OutlinedButton(
                            onPressed: () {
                              final u = _selected!['username']?.toString() ?? '';
                              Clipboard.setData(ClipboardData(text: u));
                              ScaffoldMessenger.of(context).showSnackBar(
                                  const SnackBar(content: LText('credentials.build.text.item5')));
                            },
                            child: const LText('credentials.build.text.item6'),
                          ),
                          OutlinedButton(
                            onPressed: () =>
                                _copyPassword(_selected!['id'] as String),
                            child: const LText('server.build.text.item11'),
                          ),
                        ],
                      ),
                      CredentialActionSection(
                        title: tr('credentials.build.title.item4'),
                        children: [
                          OutlinedButton(onPressed: () async { await showPasswordVersions(context, _selected!); if (mounted) await _refresh(); }, child: const LText('credentials.build.text.item7')),
                        ],
                      ),
                      CredentialActionSection(
                        title: tr('credentials.build.title.item5'),
                        children: [
                          OutlinedButton(
                            onPressed: () => _addOrEdit(existing: _selected),
                            child: const LText('common.edit'),
                          ),
                          OutlinedButton(onPressed: () async { await editItemDetails(context, _selected!); if (mounted) await _refresh(); }, child: const LText('credentials.build.text.item8')),
                        ],
                      ),
                      CredentialActionSection(
                        title: tr('server.build.title.item5'),
                        dangerous: true,
                        children: [
                          OutlinedButton(
                            onPressed: () => _deleteLogin(false),
                            child: const LText('common.delete'),
                          ),
                          OutlinedButton(
                            onPressed: () => _deleteLogin(true),
                            child: const Text('删除账户及勾选的关联内容'),
                          ),
                        ],
                      ),
                    ],
                  ),
      ),
    );
  }
}

class _TotpPanel extends StatefulWidget {
  const _TotpPanel({this.initialSelection});
  final Map<String, dynamic>? initialSelection;

  @override
  State<_TotpPanel> createState() => _TotpPanelState();
}

class _TotpPanelState extends State<_TotpPanel> {
  List<Map<String, dynamic>> _items = [];
  List<Map<String, dynamic>> _groups = [];
  String? _filterGroupId;
  Map<String, dynamic>? _selected;
  String _status = '';
  String? _liveCode;
  String? _liveCodeForId;
  String _recoveryLine = '未录入';
  int _refreshGeneration = 0;

  void _onVaultChanged() { if (mounted) _refresh(); }

  @override
  void dispose() {
    AgentBridge.vaultChanges.removeListener(_onVaultChanged);
    super.dispose();
  }

  @override
  void initState() {
    super.initState();
    _selected = widget.initialSelection;
    AgentBridge.vaultChanges.addListener(_onVaultChanged);
    _refresh();
  }

  Future<void> _refresh() async {
    final generation = ++_refreshGeneration;
    try {
      final items = await AgentBridge.listTotp();
      final groups = await loadCredentialGroups('totp');
      if (!mounted || generation != _refreshGeneration) return;
      final selectedId = _selected?['id'];
      setState(() {
        _items = items;
        _groups = groups;
        _selected = null;
        for (final row in items) {
          if (row['id'] == selectedId) _selected = row;
        }
        _filterGroupId = dropdownValueIfPresent(_filterGroupId, groups);
        _liveCode = null;
        _liveCodeForId = null;
        _status = '';
      });
      await _loadRecovery();
    } on AgentException catch (e) {
      if (mounted && generation == _refreshGeneration) setState(() => _status = AgentBridge.friendlyMessage(e));
    }
  }

  Future<void> _loadRecovery() async {
    final itemId = _selected?['item_id']?.toString();
    if (itemId == null) return;
    try {
      final status = await AgentBridge.manage({'action': 'mfa_recovery_status', 'item_id': itemId});
      if (!mounted || _selected?['item_id']?.toString() != itemId) return;
      setState(() => _recoveryLine = status['attached'] == true ? '剩余 ${status['remaining'] ?? 0} / 共 ${status['total'] ?? 0}' : '未录入');
    } catch (_) {
      if (mounted) setState(() => _recoveryLine = '未能读取');
    }
  }

  Future<void> _addTotp() async {
    if (await showTotpEditor(context, groups: _groups) && mounted) await _refresh();
  }

  Future<void> _copyCode(String id) => copyTotpCode(context, id);
  Future<void> _showCode(String id) => showTotpStatus(context, id);

  Future<Map<String, dynamic>?> _revealAfterTouchId(String reason) async {
    final id = _selected?['id'] as String?;
    if (id == null) return null;
    try {
      final session = await AgentBridge.clipboardSession();
      if (!mounted || !await requireTouchId(context, reason: reason, confirmAction: false)) return null;
      final reveal = await AgentBridge.totpReveal(id);
      return {...reveal, 'clipboard_session': session};
    } on AgentException catch (e) {
      if (mounted) setState(() => _status = AgentBridge.friendlyMessage(e));
      return null;
    }
  }

  Future<void> _showQrCode() async {
    final reveal = await _revealAfterTouchId(tr('credentials.showQrCode.text'));
    if (reveal == null || !mounted) return;
    final uri = reveal['otpauth_uri'] as String? ?? '';
    if (uri.isEmpty) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: LText('${reveal['issuer']} : ${reveal['account']}'),
        content: SizedBox(
          width: 260,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              QrImageView(data: uri, size: 220, backgroundColor: Colors.white),
              const SizedBox(height: 8),
              LText('credentials.showQrCode.text.item2', style: Theme.of(ctx).textTheme.bodySmall),
            ],
          ),
        ),
        actions: [
          FilledButton(onPressed: () => Navigator.pop(ctx), child: const LText('common.close')),
        ],
      ),
    );
  }

  Future<void> _showOtpauthUri() async {
    final reveal = await _revealAfterTouchId(tr('credentials.showOtpauthUri.text'));
    if (reveal == null || !mounted) return;
    await _showTextRevealDialog(
      context,
      title: 'otpauth URI',
      body: reveal['otpauth_uri'] as String? ?? '',
      session: reveal['clipboard_session'] as int,
      touchIdToCopy: true,
      touchIdCopyReason: tr('credentials.showOtpauthUri.text.item2'),
    );
  }

  Future<void> _showSecret() async {
    final reveal = await _revealAfterTouchId(tr('credentials.showSecret.text'));
    if (reveal == null || !mounted) return;
    await _showTextRevealDialog(
      context,
      title: tr('credentials.showSecret.title'),
      body: reveal['secret_base32'] as String? ?? '',
      session: reveal['clipboard_session'] as int,
      touchIdToCopy: true,
      touchIdCopyReason: tr('credentials.showSecret.text.item2'),
    );
  }

  Future<void> _showRecovery(Map<String, dynamic> row) async {
    final itemId = row['item_id']?.toString();
    if (itemId == null) return;
    try {
      final status = await AgentBridge.manage({'action': 'mfa_recovery_status', 'item_id': itemId});
      if (!mounted) return;
      if (status['attached'] == true) {
        await manageRecoveryEntries(context, {'id': status['id'], 'item_id': status['item_id']});
        return;
      }
      final codes = TextEditingController();
      var saving = false;
      try {
        await showDraftDialog<void>(
          context: context,
          hasChanges: () => codes.text.isNotEmpty,
          isBusy: () => saving,
          builder: (_) => StatefulBuilder(builder: (ctx, update) => AlertDialog(
            title: const Text('录入恢复码'),
            content: TextField(controller: codes, enabled: !saving, minLines: 3, maxLines: 8,
                decoration: const InputDecoration(hintText: '每行一条')),
            actions: [
              TextButton(onPressed: saving ? null : () => Navigator.maybePop(ctx), child: const LText('common.cancel')),
              FilledButton(onPressed: saving ? null : () async {
                update(() => saving = true);
                try {
                  if (!await requireTouchId(ctx, reason: '录入恢复码')) return;
                  final entries = codes.text.split(RegExp(r'[\s,;]+')).where((code) => code.trim().isNotEmpty).toList();
                  await AgentBridge.manage({'action': 'mfa_recovery_save', 'item_id': itemId, 'codes': entries});
                  if (ctx.mounted) Navigator.pop(ctx);
                  if (mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('恢复码已录入')));
                } catch (error) {
                  vaultMessage(ctx, error);
                } finally {
                  if (ctx.mounted) update(() => saving = false);
                }
              }, child: const LText('common.save')),
            ],
          )),
        );
      } finally {
        codes.dispose();
      }
    } catch (error) { vaultMessage(context, error); }
  }

  Future<void> _deleteTotp(Map<String, dynamic> row) async {
    if (!await confirmCredentialDanger(
      context,
      title: tr('credentials.deleteTotp.title'),
      message: tr('mfa.delete.confirmation', args: {'issuer': row['issuer'], 'account': row['account']}),
    )) {
      return;
    }
    if (!await requireTouchId(context, reason: tr('credentials.deleteTotp.title'), confirmed: true)) return;
    final itemId = row['item_id'] as String?;
    if (itemId == null) return;
    try {
      await AgentBridge.trashCredential(itemId);
      if (_liveCodeForId == row['id']) {
        _liveCode = null;
        _liveCodeForId = null;
      }
      await _refresh();
      if (mounted && widget.initialSelection != null && ModalRoute.of(context)?.isCurrent == true) Navigator.pop(context);
    } on AgentException catch (e) {
      if (mounted) setState(() => _status = e.message);
    }
  }

  Future<void> _select(Map<String, dynamic> row) async {
    if (defaultTargetPlatform == TargetPlatform.android) {
      await showCredentialDetailSheet(context, _TotpPanel(initialSelection: row));
      if (mounted) await _refresh();
      return;
    }
    setState(() {
      _selected = row;
      _liveCode = null;
      _liveCodeForId = null;
    });
    await _loadRecovery();
  }

  @override
  Widget build(BuildContext context) {
    final visibleItems = _items
        .where((row) =>
            _filterGroupId == null || row['group_id'] == _filterGroupId)
        .toList();
    void selectGroup(String? value) => setState(() {
      _filterGroupId = value;
      _selected = null;
      _liveCode = null;
      _liveCodeForId = null;
    });
    Future<void> manageGroups() async {
      await showManageGroupsDialog(context, 'totp');
      if (mounted) await _refresh();
    }
    final emptyState = AppEmptyState(
      icon: Icons.pin_outlined,
      title: tr('credentials.build.title.item8'),
      message: tr('credentials.build.message.item4'),
    );
    return CredentialPanel(
      detailsOnly: widget.initialSelection != null,
      detailNotice: _status.isEmpty ? null : AppNotice(_status),
      header: [
        if (_status.isNotEmpty) AppNotice(_status),
          if (_liveCode != null)
            Card(
              child: Padding(
                padding: const EdgeInsets.all(12),
                child: Row(
                  children: [
                    LText('mfa.code.current', args: {'code': _liveCode},
                        style: Theme.of(context).textTheme.titleLarge),
                    const Spacer(),
                    IconButton(
                      icon: const Icon(Icons.copy),
                      onPressed: () async {
                        final code = _liveCode;
                        if (code == null) return;
                        try {
                          final session = await AgentBridge.clipboardSession();
                          if (!mounted) return;
                          await AgentBridge.copyConcealed(code, session: session);
                        } catch (error) { vaultMessage(context, error); return; }
                        if (!mounted) return;
                        ScaffoldMessenger.of(context).showSnackBar(
                          const SnackBar(content: LText('credentials.build.text.item11')),
                        );
                      },
                    ),
                  ],
                ),
              ),
            ),
      ],
      body: CredentialWorkspace(
        detailsOnly: widget.initialSelection != null,
            list: buildGroupedList(
                      scope: 'totp',
                      groups: _groups,
                      items: visibleItems,
                      emptyState: emptyState,
                      toolbar: CredentialListToolbar(
                        selectedGroupId: _filterGroupId,
                        onGroupChanged: selectGroup,
                        addLabel: 'credentials.build.text.item9',
                        onAdd: _addTotp,
                        actions: {'groups.showManageGroupsDialog.text': manageGroups},
                      ),
                      tileBuilder: (row) {
                        final selected = _selected?['id'] == row['id'];
                        return selectableCredentialTile(
                          context: context,
                          selected: selected,
                          icon: Icons.pin_outlined,
                          title: Text(row['issuer']?.toString() ?? 'TOTP'),
                          subtitle: Text('${row['account'] ?? ''}${(row['pending_rule_count'] as num? ?? 0) > 0 ? tr('credentials.labels.text') : ''}'),
                          onTap: () => _select(row),
                        );
                      },
                  ),
            detail: _selected == null
                ? null
                : CredentialDetails(
                    title: '${_selected!['issuer']} : ${_selected!['account']}',
                    icon: Icons.pin_outlined,
                    fields: {
                      tr('mfa.fields.issuer'): _selected!['issuer']?.toString() ?? '',
                      tr('credentials.build.text.item12'): _selected!['account']?.toString() ?? '',
                      tr('credentials.build.text.item13'): tr('credentials.build.text.item14')
                    },
                  ),
            actions: _selected == null
                ? null
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      CredentialActionSection(
                        title: '恢复码',
                        children: [
                          Text(_recoveryLine),
                          OutlinedButton(onPressed: () async { await _showRecovery(_selected!); await _loadRecovery(); }, child: const Text('查看或录入')),
                        ],
                      ),
                      CredentialActionSection(
                        title: tr('credentials.build.title.item9'),
                        children: [
                          FilledButton.tonal(
                            onPressed: () => _copyCode(_selected!['id'] as String),
                            child: const LText('credentials.build.text.item15'),
                          ),
                          OutlinedButton(
                            onPressed: () => _showCode(_selected!['id'] as String),
                            child: LText(_liveCodeForId == _selected!['id']
                                ? tr('credentials.build.text.item16')
                                : tr('credentials.build.text.item17')),
                          ),
                        ],
                      ),
                      CredentialActionSection(
                        title: tr('credentials.build.title.item10'),
                        children: [
                          OutlinedButton(
                              onPressed: _showQrCode, child: const LText('credentials.build.text.item18')),
                          OutlinedButton(
                              onPressed: _showOtpauthUri,
                              child: const LText('otpauth URI')),
                          OutlinedButton(
                              onPressed: _showSecret, child: const LText('credentials.build.text.item19')),
                        ],
                      ),
                      CredentialActionSection(
                        title: tr('credentials.build.title.item5'),
                        children: [
                          OutlinedButton(onPressed: () async { await editTotp(context, _selected!); if (mounted) await _refresh(); }, child: const LText('common.edit')),
                          OutlinedButton(
                            onPressed: () {
                              final itemId = _selected!['item_id'] as String?;
                              if (itemId == null) return;
                              showMoveItemToGroupDialog(
                                context,
                                scope: 'totp',
                                itemId: itemId,
                                currentGroupId: _selected!['group_id'] as String?,
                              ).then((_) => _refresh());
                            },
                            child: const LText('credentials.build.text.item20'),
                          ),
                        ],
                      ),
                      CredentialActionSection(
                        title: tr('server.build.title.item5'),
                        dangerous: true,
                        children: [
                          OutlinedButton(
                            onPressed: () => _deleteTotp(_selected!),
                            child: const LText('common.delete'),
                          ),
                        ],
                      ),
                    ],
                  ),
      ),
    );
  }
}

class _SshKeysPanel extends StatefulWidget {
  @override
  State<_SshKeysPanel> createState() => _SshKeysPanelState();
}

class _SshKeysPanelState extends State<_SshKeysPanel> {
  List<Map<String, dynamic>> _items = [];
  List<Map<String, dynamic>> _groups = [];
  String? _filterGroupId;
  Map<String, dynamic>? _selected;
  String _status = '';
  String _storagePath = '';
  String _agentSocket = '';
  bool _deleting = false;
  int _refreshGeneration = 0;

  void _onVaultChanged() { if (mounted) _refresh(); }

  @override
  void dispose() {
    AgentBridge.vaultChanges.removeListener(_onVaultChanged);
    super.dispose();
  }

  @override
  void initState() {
    super.initState();
    AgentBridge.vaultChanges.addListener(_onVaultChanged);
    _refresh();
  }

  Future<void> _refresh() async {
    final generation = ++_refreshGeneration;
    try {
      final response = await AgentBridge.request({'type': 'ssh_key_list'});
      final payload = AgentBridge.payloadOf(response);
      final items = (payload['items'] as List<dynamic>? ?? [])
          .map((item) => Map<String, dynamic>.from(item as Map)).toList();
      if (!mounted || generation != _refreshGeneration) return;
      final groups = await loadCredentialGroups('ssh');
      if (!mounted || generation != _refreshGeneration) return;
      Map<String, dynamic>? selected;
      for (final row in items) {
        if (row['id'] == _selected?['id']) selected = row;
      }
      setState(() {
        _items = items;
        _groups = groups;
        _selected = selected;
        _filterGroupId = dropdownValueIfPresent(_filterGroupId, groups);
        _storagePath = payload['storage_path']?.toString() ?? '';
        _agentSocket = payload['agent_socket']?.toString() ?? '';
        _status = '';
      });
    } on AgentException catch (e) {
      if (mounted && generation == _refreshGeneration) setState(() => _status = AgentBridge.friendlyMessage(e));
    }
  }

  Future<void> _generate() async {
    if (_deleting) return;
    if (await showSshKeyGenerator(context, initialGroupId: _filterGroupId) && mounted) await _refresh();
  }

  void _copyPublicKey(Map<String, dynamic> row) {
    final pub = row['public_openssh']?.toString() ?? '';
    Clipboard.setData(ClipboardData(text: pub));
    ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: LText('credentials.copyPublicKey.text')));
  }

  Future<void> _delete(Map<String, dynamic> row) async {
    if (_deleting) return;
    final itemId = row['item_id'] as String?;
    if (itemId == null) return;
    setState(() => _deleting = true);
    try {
      if (!await confirmCredentialDanger(context,
          title: tr('credentials.delete.title'),
          message: tr('ssh.delete.confirmation', args: {'label': row['label'] ?? 'SSH'}))) return;
      if (!mounted || !await requireTouchId(context,
          reason: tr('credentials.delete.title'), confirmed: true)) return;
      await AgentBridge.trashCredential(itemId);
      await _refresh();
      if (mounted) setState(() => _status = tr('credentials.delete.text'));
    } on AgentException catch (e) {
      if (mounted) setState(() => _status = AgentBridge.friendlyMessage(e));
    } catch (_) {
      if (mounted) setState(() => _status = tr('credentials.delete.text.item2'));
    } finally {
      if (mounted) setState(() => _deleting = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final visibleItems = _items
        .where((row) =>
            _filterGroupId == null || row['group_id'] == _filterGroupId)
        .toList();
    return AbsorbPointer(
      absorbing: _deleting,
      child: Padding(
      padding: const EdgeInsets.fromLTRB(24, 12, 24, 20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (_status.isNotEmpty) AppNotice(_status),
          if (_deleting) const LinearProgressIndicator(minHeight: 2),
          Expanded(
              child: CredentialWorkspace(
            list: buildGroupedList(
                      scope: 'ssh',
                      groups: _groups,
                      items: visibleItems,
                      emptyState: AppEmptyState(
                        icon: Icons.terminal_rounded,
                        title: tr('credentials.build.title.item11'),
                        message: tr('credentials.build.message.item5'),
                      ),
                      toolbar: CredentialListToolbar(
                        selectedGroupId: _filterGroupId,
                        onGroupChanged: (value) => setState(() {
                          _filterGroupId = value;
                          _selected = null;
                        }),
                        addLabel: 'credentials.build.text.item21',
                        onAdd: _generate,
                        actions: {
                          'credentials.build.text.item22': () async {
                            await transferSshKey(context);
                            if (mounted) await _refresh();
                          },
                          if (Theme.of(context).platform == TargetPlatform.macOS)
                            'ssh.git.settings': () => showGitSshSettings(context),
                          'groups.showManageGroupsDialog.text': () async {
                            await showManageGroupsDialog(context, 'ssh');
                            if (mounted) await _refresh();
                          },
                        },
                      ),
                      tileBuilder: (row) {
                        final pub = row['public_openssh']?.toString() ?? '';
                        final selected = _selected?['id'] == row['id'];
                        return selectableCredentialTile(
                          context: context,
                          selected: selected,
                          icon: Icons.terminal_rounded,
                          title: Text(row['label']?.toString() ?? 'SSH'),
                          subtitle: Text(
                            pub.length > 48 ? '${pub.substring(0, 48)}…' : pub,
                            maxLines: 2,
                          ),
                          trailing: row['is_default'] == true
                              ? const Chip(label: LText('credentials.build.text.item23'))
                              : null,
                          onTap: () => setState(() { _selected = row; }),
                        );
                      },
                  ),
            detail: _selected == null
                ? null
                : CredentialDetails(
                    title: _selected!['label']?.toString() ?? 'SSH',
                    icon: Icons.terminal_rounded,
                    fields: {
                      tr('ssh.fields.publicKey'): _selected!['public_openssh']?.toString() ?? '',
                      tr('credentials.build.text.item24'): _selected!['is_default'] == true ? tr('common.yes') : tr('common.no'),
                      tr('vault.vaultOverview.text.item13'): tr('credentials.build.text.item25'),
                      tr('credentials.build.text.item26'): _storagePath,
                      tr('credentials.build.text.item27'): _agentSocket,
                      tr('ssh.fields.privateKeyFile'): tr('ssh.storage.noPrivateKeyFile'),
                    },
                  ),
            actions: _selected == null
                ? null
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      CredentialActionSection(
                        title: tr('credentials.build.title.item12'),
                        children: [
                          FilledButton.tonal(
                            onPressed: () => _copyPublicKey(_selected!),
                            child: const LText('credentials.build.text.item28'),
                          ),
                          OutlinedButton(onPressed: () async {
                            if (!await requireTouchId(context, reason: tr('credentials.build.reason'))) return;
                            try { await AgentBridge.request({'type':'ssh_select_key','key_id':_selected!['id']}); if (mounted) setState(() => _status=tr('credentials.build.text.item29')); } catch(e) { vaultMessage(context,e); }
                          }, child: const LText('credentials.build.text.item30')),
                        ],
                      ),
                      CredentialActionSection(
                        title: tr('credentials.build.title.item13'),
                        children: [
                          OutlinedButton(onPressed: () => transferSshKey(context, keyId: _selected!['id'].toString()), child: const LText('credentials.build.text.item31')),
                        ],
                      ),
                      CredentialActionSection(
                        title: tr('credentials.build.title.item5'),
                        children: [
                          OutlinedButton(onPressed: () => editItemDetails(context, _selected!), child: const LText('credentials.build.text.item8')),
                          OutlinedButton(
                            onPressed: () {
                              final itemId = _selected!['item_id'] as String?;
                              if (itemId == null) return;
                              showMoveItemToGroupDialog(
                                context,
                                scope: 'ssh',
                                itemId: itemId,
                                currentGroupId: _selected!['group_id'] as String?,
                              ).then((_) => _refresh());
                            },
                            child: const LText('credentials.build.text.item20'),
                          ),
                        ],
                      ),
                      CredentialActionSection(
                        title: tr('server.build.title.item5'),
                        dangerous: true,
                        children: [
                          OutlinedButton.icon(
                            onPressed: () => _delete(_selected!),
                            icon: const Icon(Icons.delete_outline_rounded),
                            label: const LText('common.delete'),
                          ),
                        ],
                      ),
                    ],
                  ),
          )),
          LText(
            'credentials.build.text.item32',
            style: TextStyle(fontSize: 11, color: AppColors.muted),
          ),
        ],
      ),
    ));
  }
}

class SecurityCenterTab extends StatelessWidget {
  const SecurityCenterTab({super.key, this.busy = false});

  final bool busy;

  @override
  Widget build(BuildContext context) => ListView(
    padding: const EdgeInsets.fromLTRB(24, 6, 24, 24),
    children: [
      if (defaultTargetPlatform == TargetPlatform.macOS) ...[
        _TouchIdEncryptionPanel(busy: busy),
        const SizedBox(height: 16),
      ],
      const CredentialSecurityReport(),
      if (defaultTargetPlatform != TargetPlatform.android) ...const [
        SizedBox(height: 16),
        SshAuthLogPanel(),
      ],
    ],
  );
}

class _TouchIdEncryptionPanel extends StatefulWidget {
  const _TouchIdEncryptionPanel({required this.busy});

  final bool busy;

  @override
  State<_TouchIdEncryptionPanel> createState() => _TouchIdEncryptionPanelState();
}

class _TouchIdEncryptionPanelState extends State<_TouchIdEncryptionPanel> {
  static const _schemes = {
    'p256': 'settings.security.touchIdEncryption.standard',
    'mlkem768': 'settings.security.touchIdEncryption.quantum',
  };

  Map<String, String> _encryption = {};
  String? _selectedScheme;
  String _message = '';
  bool _loading = false;
  bool _configuring = false;
  bool get _busy => widget.busy || _loading || _configuring;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _message = '';
    });
    try {
      final encryption = await AgentBridge.touchIdEncryptionStatus();
      if (!mounted) return;
      setState(() {
        _encryption = encryption;
        _selectedScheme = encryption['scheme'];
      });
    } catch (_) {
      if (mounted) setState(() => _message = tr('settings.load.status'));
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  String _resultMessage(String code) => tr(switch (code) {
    'ok' => 'settings.security.touchIdEncryption.applied',
    'unsupportedSystem' => 'settings.security.touchIdEncryption.unsupportedSystem',
    'unsupportedDevice' => 'settings.security.touchIdEncryption.unsupportedDevice',
    'quantumUnavailable' => 'settings.security.touchIdEncryption.quantumUnavailable',
    'biometryUnavailable' => 'settings.security.touchIdEncryption.biometryUnavailable',
    'wrongPassword' => 'vault.unlock.text.item2',
    'cancelled' => 'settings.security.touchIdEncryption.cancelled',
    _ => 'settings.security.touchIdEncryption.failed',
  });

  Future<void> _configure(String scheme) async {
    if (_busy) return;
    final blocker = _encryption['quantum_blocker'];
    if (scheme == 'mlkem768' && blocker != null) {
      setState(() => _message = _resultMessage(blocker));
      return;
    }
    setState(() {
      _configuring = true;
      _message = '';
    });
    var password = '';
    try {
      final accepted = await showDialog<bool>(context: context, builder: (ctx) => AlertDialog(
        title: const LText('settings.security.touchIdEncryption.label'),
        content: TextField(
          obscureText: true,
          autofocus: true,
          autocorrect: false,
          enableSuggestions: false,
          decoration: InputDecoration(labelText: tr('auth.masterPassword.placeholder')),
          onChanged: (value) => password = value,
          onSubmitted: (value) { if (value.isNotEmpty) Navigator.pop(ctx, true); },
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const LText('common.cancel')),
          FilledButton(
            onPressed: () { if (password.isNotEmpty) Navigator.pop(ctx, true); },
            child: const LText('auth.verify'),
          ),
        ],
      ));
      if (accepted != true || !mounted) return;
      final pending = AgentBridge.configureTouchIdEncryption(scheme, password);
      password = '';
      final result = await pending;
      if (!mounted) return;
      setState(() {
        if (result == 'ok') {
          _encryption = {..._encryption, 'scheme': scheme, 'configured_scheme': scheme};
        }
        _message = _resultMessage(result);
      });
    } catch (_) {
      if (mounted) setState(() => _message = _resultMessage('failed'));
    } finally {
      password = '';
      if (mounted) setState(() => _configuring = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final selected = _selectedScheme;
    final configured = _encryption['configured_scheme'];
    final blocker = _encryption['quantum_blocker'];
    final canChange = !_busy && _schemes.containsKey(_encryption['scheme']);
    final message = _message.isEmpty && blocker != null ? _resultMessage(blocker) : _message;
    return AppPanel(
      title: 'settings.security.touchIdEncryption.label',
      subtitle: 'settings.security.touchIdEncryption.requirements',
      icon: Icons.fingerprint_rounded,
      trailing: IconButton(
        onPressed: _busy ? null : _load,
        tooltip: tr('common.reload'),
        icon: const Icon(Icons.refresh_rounded),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        RadioGroup<String>(
          groupValue: selected,
          onChanged: (value) {
            if (!canChange || value == null) return;
            setState(() {
              _selectedScheme = value;
              _message = '';
            });
          },
          child: Column(children: [
            for (final entry in _schemes.entries)
              RadioListTile<String>(
                value: entry.key,
                enabled: canChange,
                contentPadding: EdgeInsets.zero,
                title: LText(entry.value),
                secondary: configured == entry.key
                    ? const LText('settings.security.touchIdEncryption.current')
                    : null,
              ),
          ]),
        ),
        const SizedBox(height: 12),
        FilledButton(
          onPressed: canChange && selected != null ? () => _configure(selected) : null,
          child: LText(selected == configured && configured != null
              ? 'settings.security.touchIdEncryption.reconfigure'
              : 'settings.security.touchIdEncryption.start'),
        ),
        if (_loading || _configuring || message.isNotEmpty) ...[
          const SizedBox(height: 12),
          if (_loading)
            const LinearProgressIndicator()
          else if (_configuring)
            const LText('settings.security.touchIdEncryption.verifying')
          else
            AppNotice(message),
        ],
      ]),
    );
  }
}
