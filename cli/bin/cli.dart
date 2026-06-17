import 'dart:io';

void main(List<String> args) {
  if (args.isEmpty) {
    print("Usage: dart run bin/main.dart <logfile>");
    exit(1);
  }

  final file = File(args[0]);

  if (!file.existsSync()) {
    print("File not found: ${args[0]}");
    exit(1);
  }

  final lines = file.readAsLinesSync();
  printBanner();
  final analyzer = LogAnalyzer();
  analyzer.process(lines);
  analyzer.printReport();
}

void printBanner() {
  print('''
\x1B[31m
   ██╗      ██████╗  ██████╗ ███████╗██████╗ ███████╗ ██████╗████████╗██████╗ ███████╗
   ██║     ██╔═══██╗██╔════╝ ██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔══██╗██╔════╝
   ██║     ██║   ██║██║  ███╗█████╗  ██████╔╝█████╗  ██║        ██║   ██████╔╝█████╗  
   ██║     ██║   ██║██║   ██║██╔══╝  ██╔═══╝ ██╔══╝  ██║        ██║   ██╔══██╗██╔══╝  
   ███████╗╚██████╔╝╚██████╔╝███████╗██║     ███████╗╚██████╗   ██║   ██║  ██║███████╗
   ╚══════╝ ╚═════╝  ╚═════╝ ╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝
\x1B[0m
        \x1B[36m[ LogSpectre - Windows Log Analyzer ]\x1B[0m
        \x1B[33m[ Built for Detection • Analysis • Recon ]\x1B[0m
''');
}

class LogEntry {
  String raw;
  String? timestamp;
  String? level;
  String? component;
  String? message;

  LogEntry(this.raw);
}

class Colors {
  static const reset = '\x1B[0m';
  static const red = '\x1B[31m';
  static const green = '\x1B[32m';
  static const yellow = '\x1B[33m';
  static const blue = '\x1B[34m';
  static const cyan = '\x1B[36m';
  static const bold = '\x1B[1m';
}

class LogAnalyzer {
  int total = 0;
  int info = 0;
  int warnings = 0;
  int errors = 0;

  List<LogEntry> suspicious = [];
  List<LogEntry> allEntries = [];
  Map<String, int> componentCount = {};

  final RegExp logRegex = RegExp(
    r'^([\d\-:\s,]+)\s+(Info|Warning|Error)\s+(\w+)\s+(.*)$',
  );

  void process(List<String> lines) {
    for (var line in lines) {
      if (line.trim().isEmpty) continue;

      total++;

      final entry = parse(line);
      allEntries.add(entry);

      classify(entry);
      countComponent(entry);
    }
  }

  LogEntry parse(String line) {
    final entry = LogEntry(line);

    final match = logRegex.firstMatch(line);

    if (match != null) {
      entry.timestamp = match.group(1)?.trim();
      entry.level = match.group(2);
      entry.component = match.group(3);
      entry.message = match.group(4);
    } else {
      entry.message = line;
    }

    return entry;
  }

  void classify(LogEntry entry) {
    final msg = entry.message?.toLowerCase() ?? "";

    switch (entry.level) {
      case "Info":
        info++;
        break;
      case "Warning":
        warnings++;
        suspicious.add(entry);
        break;
      case "Error":
        errors++;
        suspicious.add(entry);
        return;
    }

    if (msg.contains("fail") ||
        msg.contains("error") ||
        msg.contains("0x80004005")) {
      suspicious.add(entry);
    }
  }

  void countComponent(LogEntry entry) {
    final comp = entry.component ?? "UNKNOWN";
    componentCount[comp] = (componentCount[comp] ?? 0) + 1;
  }

  void printReport() {
    print(
      "\n${Colors.bold}${Colors.blue}================= LOG ANALYSIS REPORT =================${Colors.reset}\n",
    );

    print("${Colors.cyan}[SUMMARY]${Colors.reset}");
    print("Total Logs     : $total");
    print("${Colors.green}Info           : $info${Colors.reset}");
    print("${Colors.yellow}Warnings       : $warnings${Colors.reset}");
    print("${Colors.red}Errors         : $errors${Colors.reset}");

    print("\n${Colors.cyan}[CRITICAL EVENTS]${Colors.reset}");
    final critical = suspicious.take(5).toList();
    for (int i = 0; i < critical.length; i++) {
      print("${Colors.red}${i + 1}. ${critical[i].message}${Colors.reset}");
    }

    print("\n${Colors.cyan}[COMPONENT BREAKDOWN]${Colors.reset}");
    componentCount.forEach((key, value) {
      print("${Colors.blue}$key${Colors.reset} : $value");
    });

    print("\n${Colors.cyan}[TIMELINE - First 10 Events]${Colors.reset}");
    for (var e in allEntries.take(10)) {
      print(formatEntry(e));
    }

    print("\n${Colors.cyan}[SUSPICIOUS EVENTS]${Colors.reset}");
    for (var s in suspicious.take(10)) {
      print("${Colors.red}[!] ${formatEntry(s)}${Colors.reset}");
    }

    print(
      "\n${Colors.bold}${Colors.blue}======================================================${Colors.reset}\n",
    );
  }

  String formatEntry(LogEntry e) {
    String levelColor;

    switch (e.level) {
      case "Info":
        levelColor = Colors.green;
        break;
      case "Warning":
        levelColor = Colors.yellow;
        break;
      case "Error":
        levelColor = Colors.red;
        break;
      default:
        levelColor = Colors.reset;
    }

    return "${Colors.cyan}${e.timestamp ?? 'N/A'}${Colors.reset} | "
        "$levelColor${e.level ?? 'UNK'}${Colors.reset} | "
        "${Colors.blue}${e.component ?? 'UNK'}${Colors.reset} | "
        "${e.message ?? ''}";
  }
}
