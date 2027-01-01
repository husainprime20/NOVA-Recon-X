package com.novareconx.mobile

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

private val Ink = Color(0xFF141417)
private val Panel = Color(0xFF18181C)
private val Raised = Color(0xFF212127)
private val Silver = Color(0xFFEBEAF0)
private val Muted = Color(0xFF636376)
private val Mint = Color(0xFF59C786)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prefs = getSharedPreferences("nova", MODE_PRIVATE)
        setContent {
            var baseUrl by remember { mutableStateOf(prefs.getString("url", "http://10.0.2.2:8000") ?: "http://10.0.2.2:8000") }
            var apiKey by remember { mutableStateOf("") }
            var page by remember { mutableIntStateOf(0) }
            var health by remember { mutableStateOf("NOT CONNECTED") }
            var output by remember { mutableStateOf("Connect to your NOVA API to begin.") }
            var target by remember { mutableStateOf("") }
            var reference by remember { mutableStateOf("") }
            var assessmentId by remember { mutableStateOf("") }
            var busy by remember { mutableStateOf(false) }
            val scope = rememberCoroutineScope()

            MaterialTheme(colorScheme = darkColorScheme(
                primary = Silver, onPrimary = Ink, background = Ink, surface = Panel,
                surfaceVariant = Raised, onSurface = Silver, onBackground = Silver,
                secondary = Mint, outline = Color(0xFF303B44)
            )) {
                Scaffold(
                    containerColor = Ink,
                    bottomBar = {
                        NavigationBar(containerColor = Panel, contentColor = Silver) {
                            listOf("Overview", "Assess", "Results", "Connect").forEachIndexed { i, label ->
                                val icons = listOf(Icons.Rounded.Dashboard, Icons.Rounded.Radar, Icons.Rounded.FactCheck, Icons.Rounded.Tune)
                                NavigationBarItem(
                                    selected = page == i, onClick = { page = i },
                                    icon = { Icon(icons[i], contentDescription = label) },
                                    label = { Text(label) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = Silver, selectedTextColor = Silver,
                                        indicatorColor = Raised, unselectedIconColor = Muted, unselectedTextColor = Muted
                                    )
                                )
                            }
                        }
                    }
                ) { padding ->
                    Column(Modifier.fillMaxSize().background(Ink).padding(padding).verticalScroll(rememberScrollState()).padding(20.dp)) {
                        Text("N O V A", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Black, color = Silver)
                        Text("RECON X  /  MOBILE WORKSTATION", style = MaterialTheme.typography.labelSmall, color = Muted)
                        Spacer(Modifier.height(22.dp))
                        when (page) {
                            0 -> {
                                Text("Overview", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                                Spacer(Modifier.height(6.dp)); Text("Security intelligence at a glance.", color = Muted)
                                Spacer(Modifier.height(18.dp))
                                Surface(color = Panel, shape = RoundedCornerShape(6.dp), modifier = Modifier.fillMaxWidth()) {
                                    Column(Modifier.padding(18.dp)) {
                                        Text("BACKEND STATUS", color = Muted, style = MaterialTheme.typography.labelSmall)
                                        Spacer(Modifier.height(10.dp))
                                        Text("● $health", color = if (health == "ONLINE") Mint else Silver, fontWeight = FontWeight.Bold)
                                        Spacer(Modifier.height(14.dp))
                                        Button(onClick = { scope.launch { busy = true; output = apiCall(baseUrl, "/api/health", "GET", apiKey, null).also { health = if (it.startsWith("HTTP 200")) "ONLINE" else "UNAVAILABLE" }; busy = false } }) { Text("Check connection") }
                                    }
                                }
                                Spacer(Modifier.height(14.dp))
                                Surface(color = Panel, shape = RoundedCornerShape(16.dp), modifier = Modifier.fillMaxWidth()) {
                                    Column(Modifier.padding(18.dp)) {
                                        Text("AUTHORIZED ASSESSMENT", color = Muted, style = MaterialTheme.typography.labelSmall)
                                        Spacer(Modifier.height(8.dp)); Text("Run the NOVA engine against an approved target.", color = Silver)
                                        Spacer(Modifier.height(14.dp)); Button(onClick = { page = 1 }) { Text("New assessment") }
                                    }
                                }
                            }
                            1 -> {
                                Text("New assessment", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                                Spacer(Modifier.height(6.dp)); Text("Only assess systems you own or have permission to test.", color = Muted)
                                Spacer(Modifier.height(20.dp))
                                OutlinedTextField(target, { target = it }, modifier = Modifier.fillMaxWidth(), label = { Text("Target domain or IP") }, placeholder = { Text("example.com") }, singleLine = true)
                                Spacer(Modifier.height(12.dp))
                                OutlinedTextField(reference, { reference = it }, modifier = Modifier.fillMaxWidth(), label = { Text("Authorization reference") }, placeholder = { Text("Owner approval / ticket") })
                                Spacer(Modifier.height(12.dp))
                                Button(enabled = !busy, onClick = {
                                    if (target.isBlank() || reference.trim().length < 3 || apiKey.isBlank()) { output = "Enter target, authorization reference and API key in Connection."; return@Button }
                                    scope.launch {
                                        busy = true
                                        val body = JSONObject().put("target", target.trim()).put("authorization_confirmed", true).put("authorization_reference", reference.trim())
                                        output = apiCall(baseUrl, "/api/assessments", "POST", apiKey, body)
                                        busy = false; page = 2
                                    }
                                }, modifier = Modifier.fillMaxWidth()) { Text(if (busy) "Working…" else "Launch assessment") }
                            }
                            2 -> {
                                Text("Results", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                                Spacer(Modifier.height(12.dp))
                                OutlinedTextField(assessmentId, { assessmentId = it }, modifier = Modifier.fillMaxWidth(), label = { Text("Assessment ID") }, singleLine = true)
                                Spacer(Modifier.height(10.dp))
                                Button(enabled = !busy, onClick = { scope.launch { busy = true; output = apiCall(baseUrl, "/api/assessments/$assessmentId", "GET", apiKey, null); busy = false } }) { Text("Retrieve assessment") }
                                Spacer(Modifier.height(16.dp))
                                Surface(color = Panel, shape = RoundedCornerShape(6.dp), modifier = Modifier.fillMaxWidth()) {
                                    Text(output, modifier = Modifier.padding(16.dp), color = Silver)
                                }
                            }
                            else -> {
                                Text("Connection", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                                Spacer(Modifier.height(6.dp)); Text("Configure your authenticated NOVA API.", color = Muted)
                                Spacer(Modifier.height(18.dp))
                                OutlinedTextField(baseUrl, { baseUrl = it }, modifier = Modifier.fillMaxWidth(), label = { Text("API base URL") }, singleLine = true)
                                Spacer(Modifier.height(12.dp))
                                OutlinedTextField(apiKey, { apiKey = it }, modifier = Modifier.fillMaxWidth(), label = { Text("NOVA API key") }, visualTransformation = PasswordVisualTransformation(), singleLine = true)
                                Spacer(Modifier.height(8.dp)); Text("The API key stays in memory and is not saved to device storage.", color = Muted, style = MaterialTheme.typography.bodySmall)
                                Spacer(Modifier.height(14.dp))
                                Button(onClick = { prefs.edit().putString("url", baseUrl.trim().trimEnd('/')).apply(); output = "API URL saved on this device." }, modifier = Modifier.fillMaxWidth()) { Text("Save API URL") }
                                OutlinedButton(onClick = { scope.launch { busy = true; output = apiCall(baseUrl, "/api/health", "GET", apiKey, null); health = if (output.startsWith("HTTP 200")) "ONLINE" else "UNAVAILABLE"; busy = false } }, modifier = Modifier.fillMaxWidth()) { Text("Test connection") }
                            }
                        }
                        Spacer(Modifier.height(18.dp))
                        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth(), color = Color(0xFFA980FF), trackColor = Raised)
                        Text("NOVA OUTPUT", color = Muted, style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(top = 14.dp, bottom = 8.dp))
                        Surface(color = Panel, shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth()) {
                            Text(output, modifier = Modifier.padding(14.dp), color = Silver)
                        }
                    }
                }
            }
        }
    }
}

private suspend fun apiCall(base: String, path: String, method: String, key: String, payload: JSONObject?): String =
    withContext(Dispatchers.IO) {
        try {
            val connection = (URL(base.trim().trimEnd('/') + path).openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = 8000
                readTimeout = 120000
                setRequestProperty("Accept", "application/json")
                if (key.isNotBlank()) setRequestProperty("X-NOVA-API-Key", key)
                if (payload != null) {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json")
                    outputStream.use { it.write(payload.toString().toByteArray()) }
                }
            }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val response = stream?.bufferedReader()?.use { it.readText() } ?: "(empty response)"
            connection.disconnect()
            "HTTP $code\n$response"
        } catch (e: Exception) {
            "Connection error: ${e.message ?: "unknown error"}"
        }
    }
