import 'package:flutter/material.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:image_picker/image_picker.dart';

import 'models/detection_result.dart';
import 'services/history_service.dart';
import 'services/phishing_api_service.dart';
import 'widgets/backend_gate.dart';
import 'widgets/result_sheet.dart';

void main() => runApp(const QRURLExtractorApp());

class QRURLExtractorApp extends StatelessWidget {
  const QRURLExtractorApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      theme: ThemeData.dark().copyWith(
        primaryColor: Colors.blueAccent,
        scaffoldBackgroundColor: const Color(0xFF0A0E21),
      ),
      home: const BackendGate(child: HomeScreen()),
    );
  }
}

/// Shared pipeline: POST the URL to the backend, save to history, and show
/// the result sheet (or an error sheet if the backend is unreachable).
///
/// [onStart] and [onDone] allow the caller to drive a loading spinner.
Future<void> checkAndShowResult(
  BuildContext context,
  String url, {
  VoidCallback? onStart,
  VoidCallback? onDone,
}) async {
  final trimmedUrl = url.trim();
  if (trimmedUrl.isEmpty) return;

  final uri = Uri.tryParse(trimmedUrl);

  // URL-only gate: require absolute HTTP/HTTPS URL with a hostname.
  if (uri == null) {
    showErrorSheet(
      context,
      'Invalid input: Please scan or enter a valid HTTP/HTTPS URL.',
    );
    return;
  }

  if (!uri.hasScheme || (uri.scheme != 'http' && uri.scheme != 'https')) {
    final scheme = uri.scheme;
    showErrorSheet(
      context,
      'Unsupported link: ${scheme.isEmpty ? 'missing scheme' : scheme}. SecureScan only supports absolute HTTP/HTTPS URLs.',
    );
    return;
  }

  if (uri.host.isEmpty) {
    showErrorSheet(
      context,
      'Invalid URL: missing hostname. SecureScan only supports URLs like https://example.com.',
    );
    return;
  }

  onStart?.call();
  final api = PhishingApiService();
  final history = HistoryService();
  try {
    final result = await api.predict(url);
    await history.save(result);
    if (!context.mounted) return;
    showPredictionSheet(context, result);
  } on PhishingApiException catch (e) {
    await history.saveUnchecked(url);
    if (!context.mounted) return;
    showErrorSheet(context, e.message);
  } finally {
    onDone?.call();
    api.dispose();
  }
}

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  final TextEditingController _urlController = TextEditingController();
  bool _isChecking = false;

  Future<void> _checkUrl(String url) async {
    await checkAndShowResult(
      context,
      url,
      onStart: () => setState(() => _isChecking = true),
      onDone: () {
        if (mounted) setState(() => _isChecking = false);
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('SecureScan'),
        centerTitle: true,
        actions: [
          IconButton(
            icon: const Icon(Icons.history),
            onPressed: () {
              Navigator.push(
                context,
                MaterialPageRoute(builder: (context) => const HistoryScreen()),
              );
            },
          ),
        ],
      ),
      body: Stack(
        children: [
          SingleChildScrollView(
            child: Center(
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 20),
                child: Column(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                    const Icon(
                      Icons.qr_code_scanner,
                      size: 100,
                      color: Colors.blueAccent,
                    ),
                    const SizedBox(height: 20),
                    const Text(
                      'Scan QR Codes Safely',
                      style: TextStyle(
                        fontSize: 24,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                    const SizedBox(height: 10),
                    const Text(
                      'Detect potential scams and phishing links',
                      textAlign: TextAlign.center,
                      style: TextStyle(color: Colors.white54),
                    ),
                    const SizedBox(height: 40),
                    ElevatedButton.icon(
                      onPressed: () {
                        Navigator.push(
                          context,
                          MaterialPageRoute(
                            builder: (context) => const QRScannerScreen(),
                          ),
                        );
                      },
                      icon: const Icon(Icons.camera_alt),
                      label: const Text('Start Scanning'),
                      style: ElevatedButton.styleFrom(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 30,
                          vertical: 15,
                        ),
                        textStyle: const TextStyle(fontSize: 18),
                      ),
                    ),
                    const SizedBox(height: 16),
                    ElevatedButton.icon(
                      onPressed: () {
                        Navigator.push(
                          context,
                          MaterialPageRoute(
                            builder: (context) =>
                                const QRScannerScreen(startInUploadMode: true),
                          ),
                        );
                      },
                      icon: const Icon(Icons.photo_library),
                      label: const Text('Upload QR Image'),
                      style: ElevatedButton.styleFrom(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 30,
                          vertical: 15,
                        ),
                        textStyle: const TextStyle(fontSize: 18),
                      ),
                    ),
                    const SizedBox(height: 40),
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 40),
                      child: TextField(
                        controller: _urlController,
                        decoration: const InputDecoration(
                          hintText: 'Enter URL to check',
                          border: OutlineInputBorder(),
                          hintStyle: TextStyle(color: Colors.white54),
                        ),
                        style: const TextStyle(color: Colors.white),
                      ),
                    ),
                    const SizedBox(height: 20),
                    ElevatedButton(
                      onPressed: _isChecking
                          ? null
                          : () {
                              final url = _urlController.text.trim();
                              if (url.isNotEmpty) _checkUrl(url);
                            },
                      style: ElevatedButton.styleFrom(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 30,
                          vertical: 15,
                        ),
                        textStyle: const TextStyle(fontSize: 18),
                      ),
                      child: const Text('Check URL'),
                    ),
                  ],
                ),
              ),
            ),
          ),
          if (_isChecking) const _LoadingOverlay(),
        ],
      ),
    );
  }

  @override
  void dispose() {
    _urlController.dispose();
    super.dispose();
  }
}

class _LoadingOverlay extends StatelessWidget {
  const _LoadingOverlay();

  @override
  Widget build(BuildContext context) {
    return Positioned.fill(
      child: Container(
        color: Colors.black.withValues(alpha: 0.55),
        child: const Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              CircularProgressIndicator(color: Colors.blueAccent),
              SizedBox(height: 16),
              Text(
                'Checking URL with ML model…',
                style: TextStyle(color: Colors.white),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class QRScannerScreen extends StatefulWidget {
  const QRScannerScreen({super.key, this.startInUploadMode = false});

  final bool startInUploadMode;

  @override
  State<QRScannerScreen> createState() => _QRScannerScreenState();
}

class _QRScannerScreenState extends State<QRScannerScreen> {
  late MobileScannerController cameraController;
  final ImagePicker _imagePicker = ImagePicker();
  bool isScanning = true;
  bool _isChecking = false;

  @override
  void initState() {
    super.initState();
    cameraController = MobileScannerController();
    if (widget.startInUploadMode) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        _pickAndDecodeImage();
      });
    }
  }

  Future<void> _pickAndDecodeImage() async {
    try {
      final XFile? file = await _imagePicker.pickImage(
        source: ImageSource.gallery,
      );
      if (file == null) return;

      setState(() => isScanning = false);
      await cameraController.stop();

      final BarcodeCapture? result = await cameraController.analyzeImage(
        file.path,
      );

      if (!mounted) return;

      final barcodes = result?.barcodes ?? const <Barcode>[];
      if (barcodes.isNotEmpty && barcodes.first.rawValue != null) {
        _processScannedUrl(barcodes.first.rawValue!);
      } else {
        _showSnack('No QR code found in image');
        await _resumeScanning();
      }
    } catch (e) {
      if (!mounted) return;
      _showSnack('Failed to decode image: $e');
      await _resumeScanning();
    }
  }

  Future<void> _resumeScanning() async {
    try {
      await cameraController.start();
    } catch (_) {}
    if (!mounted) return;
    setState(() => isScanning = true);
  }

  void _showSnack(String message) {
    ScaffoldMessenger.of(
      context,
    ).showSnackBar(SnackBar(content: Text(message)));
  }

  Future<void> _processScannedUrl(String url) async {
    setState(() => isScanning = false);
    await checkAndShowResult(
      context,
      url,
      onStart: () => setState(() => _isChecking = true),
      onDone: () {
        if (mounted) setState(() => _isChecking = false);
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Stack(
        children: [
          MobileScanner(
            controller: cameraController,
            onDetect: (capture) {
              if (isScanning && !_isChecking) {
                final List<Barcode> barcodes = capture.barcodes;
                if (barcodes.isNotEmpty && barcodes.first.rawValue != null) {
                  _processScannedUrl(barcodes.first.rawValue!);
                }
              }
            },
          ),
          _buildOverlay(),
          Positioned(
            top: 50,
            left: 20,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: const [
                Text(
                  'SecureScan',
                  style: TextStyle(fontSize: 28, fontWeight: FontWeight.bold),
                ),
                Text(
                  'Align QR code within the frame',
                  style: TextStyle(color: Colors.white54),
                ),
              ],
            ),
          ),
          Positioned(
            top: 44,
            right: 12,
            child: IconButton(
              icon: const Icon(
                Icons.photo_library,
                color: Colors.white,
                size: 28,
              ),
              tooltip: 'Upload from gallery',
              onPressed: _pickAndDecodeImage,
            ),
          ),
          if (_isChecking) const _LoadingOverlay(),
        ],
      ),
    );
  }

  Widget _buildOverlay() {
    return Stack(
      children: [
        Container(color: Colors.black54),
        Center(
          child: Container(
            width: 280,
            height: 280,
            decoration: BoxDecoration(
              border: Border.all(color: Colors.blueAccent, width: 2),
              borderRadius: BorderRadius.circular(20),
            ),
          ),
        ),
      ],
    );
  }

  @override
  void dispose() {
    cameraController.dispose();
    super.dispose();
  }
}

class HistoryScreen extends StatefulWidget {
  const HistoryScreen({super.key});

  @override
  State<HistoryScreen> createState() => _HistoryScreenState();
}

class _HistoryScreenState extends State<HistoryScreen> {
  final HistoryService _history = HistoryService();
  List<HistoryEntry> _entries = [];
  bool _recheckInFlight = false;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final entries = await _history.load();
    if (!mounted) return;
    setState(() => _entries = entries);
  }

  Future<void> _clear() async {
    await _history.clear();
    if (!mounted) return;
    setState(() => _entries = []);
  }

  Color _colourFor(RiskLevel? level) {
    switch (level) {
      case RiskLevel.high:
        return const Color(0xFFE53935);
      case RiskLevel.medium:
        return const Color(0xFFFB8C00);
      case RiskLevel.low:
        return const Color(0xFFFDD835);
      case RiskLevel.safe:
        return const Color(0xFF43A047);
      case null:
        return Colors.white38;
    }
  }

  String _label(RiskLevel? level) {
    if (level == null) return 'Unchecked';
    switch (level) {
      case RiskLevel.high:
        return 'Phishing';
      case RiskLevel.medium:
        return 'Suspicious';
      case RiskLevel.low:
        return 'Low risk';
      case RiskLevel.safe:
        return 'Safe';
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Scan History'),
        centerTitle: true,
        actions: [
          if (_entries.isNotEmpty)
            IconButton(
              icon: const Icon(Icons.delete),
              onPressed: () {
                showDialog(
                  context: context,
                  builder: (ctx) => AlertDialog(
                    title: const Text('Clear History'),
                    content: const Text(
                      'Are you sure you want to clear all history?',
                    ),
                    actions: [
                      TextButton(
                        onPressed: () => Navigator.pop(ctx),
                        child: const Text('Cancel'),
                      ),
                      TextButton(
                        onPressed: () {
                          _clear();
                          Navigator.pop(ctx);
                        },
                        child: const Text('Clear'),
                      ),
                    ],
                  ),
                );
              },
            ),
        ],
      ),
      body: Stack(
        children: [
          if (_entries.isEmpty)
            const Center(
              child: Text(
                'No scan history yet.',
                style: TextStyle(color: Colors.white54),
              ),
            )
          else
            ListView.builder(
              itemCount: _entries.length,
              itemBuilder: (context, index) {
                final e = _entries[index];
                final colour = _colourFor(e.riskLevel);
                final ts = e.timestamp;
                return ListTile(
                  leading: Icon(Icons.link, color: colour),
                  title: Text(
                    e.url,
                    style: const TextStyle(color: Colors.white),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                  subtitle: Text(
                    '${_label(e.riskLevel)} · '
                    '${ts.day}/${ts.month}/${ts.year} '
                    '${ts.hour}:${ts.minute.toString().padLeft(2, '0')}',
                    style: TextStyle(color: colour.withValues(alpha: 0.9)),
                  ),
                  trailing: IconButton(
                    icon: const Icon(Icons.refresh, color: Colors.white54),
                    tooltip: 'Re-check URL',
                    onPressed: _recheckInFlight ? null : () => _recheck(e.url),
                  ),
                  onTap: () => _recheck(e.url),
                );
              },
            ),
          if (_recheckInFlight) const _LoadingOverlay(),
        ],
      ),
    );
  }

  Future<void> _recheck(String url) async {
    await checkAndShowResult(
      context,
      url,
      onStart: () => setState(() => _recheckInFlight = true),
      onDone: () {
        if (mounted) setState(() => _recheckInFlight = false);
      },
    );
    await _load();
  }
}
