/// Monotonic scheduler. No network, timers or persisted clock offsets in this class.
class SyncSchedule {
  SyncSchedule({Duration Function()? now}) : _now = now ?? _clock();
  static Duration Function() _clock() {
    final watch = Stopwatch()..start();
    return () => watch.elapsed;
  }
  final Duration Function() _now;
  Duration get now => _now();
  static const debounce = Duration(seconds: 15);
  static const wakeCooldown = Duration(minutes: 1);
  Duration due = Duration.zero;
  Duration? _lastFinished, _change;
  String cause = 'interval';
  bool get ready => now >= due;
  void resetSession() { _change = null; cause = 'unlock'; }
  void wake(String why) {
    // A wake never brings an outstanding local debounce forward or starts a second flight.
    if (_change != null) return;
    final earliest = (_lastFinished == null) ? now : _lastFinished! + wakeCooldown;
    final at = earliest > now ? earliest : now;
    if (due <= now && cause == 'local') return;
    if (why == 'unlock' || at < due || due <= now) { due = at; cause = why; }
  }
  void changed() { _change = now + debounce; due = _change!; cause = 'local'; }
  void immediate() { due = now; cause = 'action'; }
  void started() { _change = null; }
  void finished(Duration interval) {
    _lastFinished = now;
    if (_change != null) { due = _change!; cause = 'local'; }
    else { due = now + interval; cause = 'interval'; }
  }
}
