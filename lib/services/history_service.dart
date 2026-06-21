import 'dart:convert';

import 'package:shared_preferences/shared_preferences.dart';

import '../models/detection_result.dart';

const _historyKey = 'scan_history';
const _maxEntries = 50;

class HistoryEntry {
  final String url;
  final DateTime timestamp;
  final RiskLevel? riskLevel;
  final double? confidence;

  HistoryEntry({
    required this.url,
    required this.timestamp,
    this.riskLevel,
    this.confidence,
  });

  Map<String, dynamic> toJson() => {
    'url': url,
    'timestamp': timestamp.toIso8601String(),
    if (riskLevel != null) 'riskLevel': riskLevel!.name,
    if (confidence != null) 'confidence': confidence,
  };

  static HistoryEntry fromJson(Map<String, dynamic> json) {
    final levelStr = json['riskLevel'] as String?;
    return HistoryEntry(
      url: json['url'] as String,
      timestamp: DateTime.tryParse(json['timestamp'] as String? ?? '') ??
          DateTime.now(),
      riskLevel: levelStr == null
          ? null
          : RiskLevel.values.firstWhere(
              (l) => l.name == levelStr,
              orElse: () => RiskLevel.safe,
            ),
      confidence: (json['confidence'] as num?)?.toDouble(),
    );
  }
}

class HistoryService {
  Future<void> save(DetectionResult result) async {
    final prefs = await SharedPreferences.getInstance();
    final history = prefs.getStringList(_historyKey) ?? [];
    final entry = HistoryEntry(
      url: result.url,
      timestamp: DateTime.now(),
      riskLevel: result.riskLevel,
      confidence: result.confidence,
    );
    history.add(jsonEncode(entry.toJson()));
    if (history.length > _maxEntries) {
      history.removeRange(0, history.length - _maxEntries);
    }
    await prefs.setStringList(_historyKey, history);
  }

  Future<void> saveUnchecked(String url) async {
    final prefs = await SharedPreferences.getInstance();
    final history = prefs.getStringList(_historyKey) ?? [];
    final entry = HistoryEntry(url: url, timestamp: DateTime.now());
    history.add(jsonEncode(entry.toJson()));
    if (history.length > _maxEntries) {
      history.removeRange(0, history.length - _maxEntries);
    }
    await prefs.setStringList(_historyKey, history);
  }

  Future<List<HistoryEntry>> load() async {
    final prefs = await SharedPreferences.getInstance();
    final strings = prefs.getStringList(_historyKey) ?? [];
    return strings
        .map((s) => HistoryEntry.fromJson(jsonDecode(s) as Map<String, dynamic>))
        .toList()
        .reversed
        .toList();
  }

  Future<void> clear() async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.remove(_historyKey);
  }
}
