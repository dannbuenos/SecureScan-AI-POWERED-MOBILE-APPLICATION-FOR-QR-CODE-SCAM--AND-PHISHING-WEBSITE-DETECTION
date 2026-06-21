import 'package:flutter/material.dart';
import 'package:url_launcher/url_launcher.dart';

import '../models/detection_result.dart';

class _RiskTheme {
  final Color color;
  final IconData icon;
  final String headline;
  final String primaryButtonText;
  final bool confirmBeforeOpen;
  final bool blockOpen;

  const _RiskTheme(
    this.color,
    this.icon,
    this.headline,
    this.primaryButtonText, {
    this.confirmBeforeOpen = false,
    this.blockOpen = false,
  });
}

_RiskTheme _themeFor(RiskLevel level) {
  switch (level) {
    case RiskLevel.high:
      return const _RiskTheme(
        Color(0xFFE53935),
        Icons.gpp_bad,
        'PHISHING DETECTED',
        'Open Anyway',
        blockOpen: true,
      );
    case RiskLevel.medium:
      return const _RiskTheme(
        Color(0xFFFB8C00),
        Icons.warning_amber_rounded,
        'SUSPICIOUS URL',
        'Open Anyway',
        confirmBeforeOpen: true,
      );
    case RiskLevel.low:
      return const _RiskTheme(
        Color(0xFFFDD835),
        Icons.info_outline,
        'LOW RISK',
        'Open URL',
      );
    case RiskLevel.safe:
      return const _RiskTheme(
        Color(0xFF43A047),
        Icons.verified_user,
        'URL LOOKS SAFE',
        'Open URL',
      );
  }
}

String _humanise(String feature) {
  switch (feature) {
    case 'suspicious_tld':
      return 'Suspicious top-level domain';
    case 'suspicious_keyword_count':
      return 'Contains phishing keywords';
    case 'has_ip':
      return 'Uses raw IP address';
    case 'has_port':
      return 'Uses non-standard port';
    case 'uses_https':
      return 'No HTTPS';
    case 'num_hyphens':
      return 'Unusual number of hyphens';
    case 'num_dots':
      return 'Many dots in URL';
    case 'num_subdomains':
      return 'Deep subdomain chain';
    case 'url_length':
      return 'Very long URL';
    case 'hostname_length':
      return 'Long hostname';
    case 'num_at':
      return 'Contains "@" symbol';
    case 'num_digits':
      return 'Many digits in URL';
    case 'digit_letter_ratio':
      return 'High digit-to-letter ratio';
    case 'hostname_digit_ratio':
      return 'Digits in hostname';
    case 'pct_encoded_chars':
      return 'Heavy percent-encoding';
    case 'url_entropy':
      return 'Random-looking characters';
    default:
      return feature.replaceAll('_', ' ');
  }
}

Future<void> _launchUrl(BuildContext context, String rawUrl) async {
  final uri = Uri.tryParse(rawUrl);

  // Only open “legit” URLs coming from backend: must be absolute and use http/https.
  final isLegit =
      uri != null &&
      uri.hasScheme &&
      (uri.scheme == 'http' || uri.scheme == 'https');
  if (!isLegit) {
    if (context.mounted) {
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(const SnackBar(content: Text('Invalid URL from server')));
    }
    return;
  }

  final ok = await launchUrl(uri, mode: LaunchMode.externalApplication);
  if (!ok && context.mounted) {
    ScaffoldMessenger.of(
      context,
    ).showSnackBar(const SnackBar(content: Text('Could not open URL')));
  }
}

Future<bool> _confirmOpenDangerous(BuildContext context) async {
  final answer = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      backgroundColor: const Color(0xFF102A32),
      title: const Text(
        'Open risky URL?',
        style: TextStyle(color: Colors.white),
      ),
      content: const Text(
        'This URL was flagged as potentially dangerous. '
        'Opening it may expose you to phishing or malware. Continue?',
        style: TextStyle(color: Colors.white70),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(ctx, false),
          child: const Text('Cancel'),
        ),
        TextButton(
          onPressed: () => Navigator.pop(ctx, true),
          child: const Text(
            'Open anyway',
            style: TextStyle(color: Colors.redAccent),
          ),
        ),
      ],
    ),
  );
  return answer ?? false;
}

void showPredictionSheet(BuildContext context, DetectionResult result) {
  final theme = _themeFor(result.riskLevel);

  showModalBottomSheet(
    context: context,
    isDismissible: true,
    backgroundColor: Colors.transparent,
    builder: (sheetContext) => Container(
      padding: const EdgeInsets.all(24),
      decoration: BoxDecoration(
        color: const Color(0xFF102A32),
        borderRadius: const BorderRadius.vertical(top: Radius.circular(30)),
        border: Border(top: BorderSide(color: theme.color, width: 3)),
      ),
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(theme.icon, size: 80, color: theme.color),
            const SizedBox(height: 12),
            Text(
              theme.headline,
              style: TextStyle(
                fontSize: 22,
                fontWeight: FontWeight.bold,
                color: theme.color,
              ),
            ),
            const SizedBox(height: 10),
            Text(
              result.url,
              textAlign: TextAlign.center,
              style: const TextStyle(color: Colors.white70),
            ),
            if (result.riskLevel == RiskLevel.high &&
                result.flaggedFeatures.isNotEmpty) ...[
              const SizedBox(height: 18),
              const Align(
                alignment: Alignment.centerLeft,
                child: Text(
                  'Why this verdict:',
                  style: TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.bold,
                    color: Colors.white,
                  ),
                ),
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: result.flaggedFeatures
                    .map(
                      (f) => Chip(
                        label: Text(
                          _humanise(f),
                          style: const TextStyle(fontSize: 12),
                        ),
                        backgroundColor: theme.color.withValues(alpha: 0.2),
                        side: BorderSide(
                          color: theme.color.withValues(alpha: 0.6),
                        ),
                      ),
                    )
                    .toList(),
              ),
            ],
            const SizedBox(height: 24),
            if (theme.blockOpen) ...[
              Container(
                width: double.infinity,
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 12,
                ),
                decoration: BoxDecoration(
                  color: theme.color.withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: theme.color.withValues(alpha: 0.5)),
                ),
                child: Row(
                  children: [
                    Icon(Icons.block, color: theme.color, size: 20),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        'Access to this URL has been blocked for your safety.',
                        style: TextStyle(
                          color: theme.color,
                          fontWeight: FontWeight.w600,
                          fontSize: 13,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
              SizedBox(
                width: double.infinity,
                child: ElevatedButton(
                  style: ElevatedButton.styleFrom(
                    backgroundColor: theme.color,
                    foregroundColor: Colors.white,
                  ),
                  onPressed: () => Navigator.pop(sheetContext),
                  child: const Text('Close'),
                ),
              ),
            ] else
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton(
                      onPressed: () => Navigator.pop(sheetContext),
                      child: const Text('Close'),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: ElevatedButton(
                      style: ElevatedButton.styleFrom(
                        backgroundColor: theme.color,
                        foregroundColor: Colors.white,
                      ),
                      onPressed: () async {
                        if (theme.confirmBeforeOpen) {
                          final go = await _confirmOpenDangerous(sheetContext);
                          if (!go) return;
                        }
                        if (!sheetContext.mounted) return;
                        Navigator.pop(sheetContext);
                        await _launchUrl(context, result.url);
                      },
                      child: Text(theme.primaryButtonText),
                    ),
                  ),
                ],
              ),
            const SizedBox(height: 16),
          ],
        ),
      ),
    ),
  );
}

void showErrorSheet(BuildContext context, String message) {
  showModalBottomSheet(
    context: context,
    isDismissible: true,
    backgroundColor: Colors.transparent,
    builder: (sheetContext) => Container(
      padding: const EdgeInsets.all(24),
      decoration: const BoxDecoration(
        color: Color(0xFF102A32),
        borderRadius: BorderRadius.vertical(top: Radius.circular(30)),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Icon(Icons.cloud_off, size: 60, color: Colors.orange),
          const SizedBox(height: 12),
          const Text(
            'Could not check URL',
            style: TextStyle(
              fontSize: 20,
              fontWeight: FontWeight.bold,
              color: Colors.orange,
            ),
          ),
          const SizedBox(height: 10),
          Text(
            message,
            textAlign: TextAlign.center,
            style: const TextStyle(color: Colors.white70),
          ),
          const SizedBox(height: 20),
          ElevatedButton(
            onPressed: () => Navigator.pop(sheetContext),
            child: const Text('Close'),
          ),
          const SizedBox(height: 12),
        ],
      ),
    ),
  );
}
