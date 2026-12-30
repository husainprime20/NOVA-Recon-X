import 'package:flutter/material.dart';

void main() {
  runApp(const NovaReconApp());
}

class NovaReconApp extends StatelessWidget {
  const NovaReconApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'NOVA Recon X',
      theme: ThemeData(
        brightness: Brightness.dark,
        scaffoldBackgroundColor: const Color(0xFF0A0A0B),
        colorScheme: const ColorScheme.dark(
          primary: Color(0xFFC0C0C0),
          secondary: Color(0xFF8C969F),
          surface: Color(0xFF17191C),
        ),
        useMaterial3: true,
      ),
      home: const NovaHome(),
    );
  }
}

class NovaHome extends StatelessWidget {
  const NovaHome({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text(
          'NOVA RECON X',
          style: TextStyle(
            letterSpacing: 2,
            fontWeight: FontWeight.bold,
          ),
        ),
      ),
      body: const Center(
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(Icons.security, size: 64, color: Color(0xFFC0C0C0)),
            SizedBox(height: 20),
            Text(
              'SECURITY INTELLIGENCE',
              style: TextStyle(letterSpacing: 3, fontSize: 18),
            ),
            SizedBox(height: 8),
            Text(
              'New platform foundation',
              style: TextStyle(color: Colors.white54),
            ),
          ],
        ),
      ),
    );
  }
}
