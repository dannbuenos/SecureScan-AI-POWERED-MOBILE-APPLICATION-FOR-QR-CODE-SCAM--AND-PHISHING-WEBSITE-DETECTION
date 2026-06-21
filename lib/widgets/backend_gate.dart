import 'dart:async';

import 'package:flutter/material.dart';

import '../config/api_config.dart';
import '../services/phishing_api_service.dart';

enum _GateState { checking, online, offline }

/// Wraps the app and only reveals [child] while the FastAPI backend answers
/// `/health` with a loaded model. The gate:
///
/// 1. Runs a health check at launch.
/// 2. Polls `/health` every [_pollInterval] once online. As soon as a check
///    fails the blocking screen reappears — if the user shuts down uvicorn
///    mid-session the app kicks them back to the offline screen within the
///    polling window.
/// 3. Re-checks whenever the app returns to the foreground
///    (AppLifecycleState.resumed).
/// 4. Exposes a manual Retry button on the offline screen.
///
/// This is a deliberate hard gate: the app is useless without the ML service,
/// so we refuse to let the user scan QRs that would produce no verdict.
class BackendGate extends StatefulWidget {
  const BackendGate({super.key, required this.child});

  final Widget child;

  static const Duration _pollInterval = Duration(milliseconds: 500);

  @override
  State<BackendGate> createState() => _BackendGateState();
}

class _BackendGateState extends State<BackendGate>
    with WidgetsBindingObserver {
  _GateState _state = _GateState.checking;
  final PhishingApiService _api = PhishingApiService();
  Timer? _pollTimer;
  bool _checkInFlight = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _check();
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    _api.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      _check();
    }
  }

  void _schedulePoll() {
    _pollTimer?.cancel();
    _pollTimer = Timer.periodic(BackendGate._pollInterval, (_) => _check());
  }

  Future<void> _check() async {
    if (_checkInFlight) return;
    _checkInFlight = true;
    // Only show the "checking" spinner on the very first check — otherwise
    // every poll would flash the spinner over the app.
    if (_state == _GateState.offline && mounted) {
      setState(() => _state = _GateState.checking);
    }
    try {
      final ok = await _api.healthCheck();
      if (!mounted) return;
      if (ok) {
        if (_state != _GateState.online) {
          setState(() => _state = _GateState.online);
        }
        _schedulePoll();
      } else {
        _pollTimer?.cancel();
        setState(() => _state = _GateState.offline);
      }
    } finally {
      _checkInFlight = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    switch (_state) {
      case _GateState.online:
        return widget.child;
      case _GateState.checking:
        return const _CheckingScreen();
      case _GateState.offline:
        return _OfflineScreen(onRetry: _check);
    }
  }
}

class _CheckingScreen extends StatelessWidget {
  const _CheckingScreen();

  @override
  Widget build(BuildContext context) {
    return const Scaffold(
      body: Center(
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            CircularProgressIndicator(color: Colors.blueAccent),
            SizedBox(height: 20),
            Text(
              'Connecting to ML backend…',
              style: TextStyle(color: Colors.white70, fontSize: 16),
            ),
          ],
        ),
      ),
    );
  }
}

class _OfflineScreen extends StatelessWidget {
  const _OfflineScreen({required this.onRetry});

  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Icon(Icons.cloud_off, size: 90, color: Colors.redAccent),
              const SizedBox(height: 20),
              const Text(
                'Backend unreachable',
                textAlign: TextAlign.center,
                style: TextStyle(
                  fontSize: 24,
                  fontWeight: FontWeight.bold,
                  color: Colors.redAccent,
                ),
              ),
              const SizedBox(height: 12),
              const Text(
                'The phishing-detection service is not responding. '
                'SecureScan cannot run without the ML backend, so scanning is '
                'disabled until the connection is restored.',
                textAlign: TextAlign.center,
                style: TextStyle(color: Colors.white70, height: 1.4),
              ),
              const SizedBox(height: 24),
              Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: const Color(0xFF102A32),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    const Text(
                      'Trying to reach:',
                      style: TextStyle(
                        color: Colors.white54,
                        fontSize: 12,
                      ),
                    ),
                    const SizedBox(height: 4),
                    SelectableText(
                      ApiConfig.baseUrl,
                      style: const TextStyle(
                        color: Colors.blueAccent,
                        fontFamily: 'monospace',
                        fontSize: 15,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 20),
              const Text(
                'Checklist',
                style: TextStyle(
                  color: Colors.white,
                  fontWeight: FontWeight.bold,
                ),
              ),
              const SizedBox(height: 8),
              const _Bullet('FastAPI is running (uvicorn started with '
                  '--host 0.0.0.0)'),
              const _Bullet('Your phone and the backend are on the same '
                  'Wi-Fi network'),
              const _Bullet('The IP in lib/config/api_config.dart matches '
                  'the computer running uvicorn (ipconfig / ifconfig)'),
              const _Bullet('The training step finished and produced '
                  'models/rf_phishing_model.joblib'),
              const _Bullet("Windows Firewall hasn't blocked inbound "
                  'traffic on port 8000'),
              const SizedBox(height: 24),
              ElevatedButton.icon(
                onPressed: onRetry,
                icon: const Icon(Icons.refresh),
                label: const Text('Retry'),
                style: ElevatedButton.styleFrom(
                  padding: const EdgeInsets.symmetric(vertical: 14),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _Bullet extends StatelessWidget {
  const _Bullet(this.text);

  final String text;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text('•  ', style: TextStyle(color: Colors.blueAccent)),
          Expanded(
            child: Text(
              text,
              style: const TextStyle(color: Colors.white70, fontSize: 13),
            ),
          ),
        ],
      ),
    );
  }
}
