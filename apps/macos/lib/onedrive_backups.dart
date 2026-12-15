import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';
import 'cloud_channel_transport.dart';

/// No mutable head, replace, list of all drives, or sync ACK. Dedicated Personal app folder only.
final class DriveBackup {
  DriveBackup(this.name, this.id, this.tag, this.size, this.modified);
  final String name, id, tag;
  final int size;
  final DateTime? modified;
  static final pattern = RegExp(r'^credpivot-backup-v1-([0-9a-f]{64})\.ovb$');
  String get digest => pattern.firstMatch(name)!.group(1)!;
}

final class OneDriveBackups {
  OneDriveBackups(this.wire, this.token);
  final CloudWire wire;
  final String token;
  late String folder, drive;
  Map<String, String> get _auth => {'Authorization': 'Bearer $token'};
  Uri _graph(String path, [Map<String, String>? q]) =>
      Uri.https('graph.microsoft.com', '/v1.0/me/drive/' + path, q);
  static bool _id(Object? id) =>
      id is String && RegExp(r'^[A-Za-z0-9!_.-]{1,240}$').hasMatch(id);
  Future<void> connect() async {
    final r = await wire.req('GET', _graph('special/approot'), headers: _auth);
    statusOk(r);
    final m = r.object(), p = m['parentReference'];
    if (m['folder'] is! Map || !_id(m['id']) || p is! Map || !_id(p['driveId']))
      cloudFail('identity');
    folder = m['id'] as String;
    drive = p['driveId'] as String;
  }

  DriveBackup _item(Map m, [String? expected]) {
    final n = m['name'],
        id = m['id'],
        tag = m['eTag'],
        size = m['size'],
        p = m['parentReference'];
    if (n is! String ||
        !DriveBackup.pattern.hasMatch(n) ||
        expected != null && n != expected ||
        !_id(id) ||
        m['file'] is! Map ||
        m['remoteItem'] != null ||
        p is! Map ||
        p['driveId'] != drive ||
        p['id'] != folder ||
        tag is! String ||
        tag.isEmpty ||
        tag.length > 300 ||
        size is! int ||
        size < 5 ||
        size > maxCloudBlob) cloudFail('integrity');
    final time = m['lastModifiedDateTime'];
    return DriveBackup(n, id as String, tag, size,
        time is String ? DateTime.tryParse(time)?.toUtc() : null);
  }

  static const _fields = 'id,name,eTag,size,file,parentReference,remoteItem,lastModifiedDateTime';
  Uri _itemPath(String name) {
    if (!DriveBackup.pattern.hasMatch(name)) cloudFail('integrity');
    return _graph('items/$folder:/$name');
  }

  Future<Map<String, dynamic>?> _lookup(String name, {bool downloadLink=false}) async {
    final uri = _itemPath(name).replace(queryParameters:{
      r'$select':downloadLink ? '$_fields,@microsoft.graph.downloadUrl' : _fields
    });
    final r = await wire.req('GET', uri, headers: _auth);
    if (r.status == 404) {
      final e = r.object()['error'];
      if (e is Map && e['code'] == 'itemNotFound') return null;
      cloudFail('denied');
    }
    statusOk(r);
    final m = r.object();
    _item(m, name);
    return m;
  }

  static Uri transferUri(Object? value, {required bool upload}) {
    final u =
        value is String && value.length < 16384 ? Uri.tryParse(value) : null;
    if (u == null ||
        u.scheme != 'https' ||
        u.host.isEmpty ||
        u.hasPort ||
        u.userInfo.isNotEmpty ||
        u.hasFragment) cloudFail('integrity');
    final h = u.host.toLowerCase();
    final allowed = upload
        ? h.endsWith('.up.1drv.com') ||
            h == 'storage.live.com' ||
            h.endsWith('.storage.live.com')
        : h.endsWith('.files.1drv.com') ||
            h.endsWith('.1drv.com') ||
            h == 'onedrive.live.com' ||
            h == 'storage.live.com' ||
            h.endsWith('.storage.live.com');
    if (!allowed) cloudFail('integrity');
    return u;
  }

  Future<List<DriveBackup>> list() async {
    final start = _graph('items/$folder/children', {
      r'$top': '100',
      r'$select': _fields
    });
    var url = start;
    final out = <DriveBackup>[], seen = <String>{};
    for (var page = 0; page < 50; page++) {
      final r = await wire.req('GET', url, headers: _auth, limit: 1024 * 1024);
      statusOk(r);
      final o = r.object(), v = o['value'];
      if (v is! List) cloudFail('integrity');
      for (final raw in v) {
        if (raw is Map &&
            raw['name'] is String &&
            DriveBackup.pattern.hasMatch(raw['name'] as String))
          out.add(_item(raw));
      }
      final next = o['@odata.nextLink'];
      if (next == null) {
        out.sort((a, b) => (b.modified?.millisecondsSinceEpoch ?? 0)
            .compareTo(a.modified?.millisecondsSinceEpoch ?? 0));
        return out;
      }
      final u = next is String ? Uri.tryParse(next) : null;
      if (u == null ||
          u.scheme != 'https' ||
          u.host != start.host ||
          u.path != start.path ||
          u.userInfo.isNotEmpty ||
          u.hasPort ||
          u.hasFragment ||
          !seen.add(u.toString())) cloudFail('integrity');
      url = u;
    }
    cloudFail('size');
  }

  static void checkOvb(Uint8List data) {
    if (data.length < 5 ||
        data.length > maxCloudBlob ||
        data[0] != 79 ||
        data[1] != 86 ||
        data[2] != 66 ||
        data[3] != 49) cloudFail('integrity');
  }

  Future<Uint8List> download(DriveBackup item) async {
    final m = await _lookup(item.name, downloadLink:true);
    if (m == null) cloudFail('conflict');
    final actual = _item(m);
    if (actual.id != item.id ||
        actual.tag != item.tag ||
        actual.size != item.size) cloudFail('conflict');
    final link=m['@microsoft.graph.downloadUrl'];
    if (link is! String || link.isEmpty) cloudFail('downloadLink');
    final url = transferUri(link, upload: false);
    final r = await wire.req('GET', url, limit: item.size); // Preauthenticated URL: never add Graph Authorization.
    if (r.status==401 || r.status==403 || r.status==404 || r.status==410) cloudFail('downloadLink');
    statusOk(r);
    checkOvb(r.bytes);
    if (r.bytes.length != item.size || cloudDigest(r.bytes) != item.digest)
      cloudFail('integrity');
    final again = await _lookup(item.name);
    if (again == null || again['id'] != item.id || again['eTag'] != item.tag)
      cloudFail('conflict');
    return r.bytes;
  }

  Future<DriveBackup> upload(
      Uint8List data, Future<void> Function() guard) async {
    checkOvb(data);
    final name = 'credpivot-backup-v1-' + cloudDigest(data) + '.ovb';
    final ex = await _lookup(name);
    if (ex != null) {
      final item = _item(ex);
      await download(item);
      await guard();
      return item;
    }
    final start = await wire.req(
        'POST', _graph('items/$folder:/$name:/createUploadSession'),
        headers: {..._auth, 'Content-Type': 'application/json'},
        body: utf8.encode(jsonEncode({
          'item': {'@microsoft.graph.conflictBehavior': 'fail', 'name': name}
        })),
        write: true,
        guard: guard);
    statusOk(start, write: true);
    final url = transferUri(start.object()['uploadUrl'], upload: true);
    for (var at = 0; at < data.length;) {
      final end = min(at + 16 * 320 * 1024, data.length);
      final r = await wire.req('PUT', url,
          headers: {'Content-Range': 'bytes $at-${end - 1}/${data.length}'},
          body: Uint8List.sublistView(data, at, end),
          write: true,
          guard: guard);
      if (end < data.length) {
        if (r.status != 202) {
          statusOk(r, write: true);
          cloudFail('uncertain');
        }
        final ranges = r.object()['nextExpectedRanges'];
        if (ranges is! List || ranges.length != 1 || ranges.first != '$end-')
          cloudFail('uncertain');
      } else {
        if (r.status != 200 && r.status != 201) {
          statusOk(r, write: true);
          cloudFail('uncertain');
        }
        // The final upload-session response may omit parentReference/ETag. Resolve the exact item under the bound app folder before accepting it.
        final completed = r.object();
        if (!_id(completed['id']) ||
            completed['name'] != name ||
            completed['size'] != data.length) cloudFail('uncertain');
        final observed = await _lookup(name);
        if (observed == null || observed['id'] != completed['id'])
          cloudFail('conflict');
        final item = _item(observed, name);
        await download(item);
        await guard();
        return item;
      }
      at = end;
    }
    cloudFail('uncertain');
  }
}
