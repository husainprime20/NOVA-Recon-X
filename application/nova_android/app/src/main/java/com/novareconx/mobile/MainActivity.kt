package com.novareconx.mobile

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

private val Ink = Color(0xFF0D0C12)
private val Shell = Color(0xFF121119)
private val Panel = Color(0xFF181720)
private val Raised = Color(0xFF211F2A)
private val Purple = Color(0xFFA980FF)
private val PurpleDeep = Color(0xFF65489A)
private val Silver = Color(0xFFF0EDF6)
private val Muted = Color(0xFF858092)
private val Mint = Color(0xFF59C786)
private val Border = Color(0xFF302C3B)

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

            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Purple, onPrimary = Ink, background = Ink, surface = Panel,
                    surfaceVariant = Raised, onSurface = Silver, onBackground = Silver,
                    secondary = Mint, outline = Border
                )
            ) {
                Scaffold(
                    containerColor = Ink,
                    bottomBar = {
                        NavigationBar(containerColor = Shell, contentColor = Silver, tonalElevation = 0.dp) {
                            val labels = listOf("Overview", "Assess", "Results", "Connect")
                            val icons = listOf(Icons.Rounded.Dashboard, Icons.Rounded.Radar, Icons.Rounded.FactCheck, Icons.Rounded.Tune)
                            labels.forEachIndexed { i, label ->
                                NavigationBarItem(
                                    selected = page == i,
                                    onClick = { page = i },
                                    icon = { Icon(icons[i], contentDescription = label, modifier = Modifier.size(21.dp)) },
                                    label = { Text(label, fontSize = 10.sp, fontWeight = if (page == i) FontWeight.SemiBold else FontWeight.Normal) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = Purple, selectedTextColor = Purple,
                                        indicatorColor = Purple.copy(alpha = .13f),
                                        unselectedIconColor = Muted, unselectedTextColor = Muted
                                    )
                                )
                            }
                        }
                    }
                ) { padding ->
                    Box(Modifier.fillMaxSize().background(Ink).padding(padding)) {
                        AmbientBackdrop()
                        Column(
                            Modifier.fillMaxSize().verticalScroll(rememberScrollState())
                                .padding(horizontal = 18.dp).padding(top = 18.dp, bottom = 24.dp)
                        ) {
                            BrandHeader(health, busy)
                            Spacer(Modifier.height(24.dp))
                            when (page) {
                                0 -> {
                                    Text("Command overview", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold, color = Silver)
                                    Text("Your security intelligence workspace.", color = Muted, style = MaterialTheme.typography.bodyMedium)
                                    Spacer(Modifier.height(18.dp))
                                    HeroCard(onAssess = { page = 1 })
                                    Spacer(Modifier.height(14.dp))
                                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                                        MetricCard("API STATUS", health, if (health == "ONLINE") Mint else Purple, Modifier.weight(1f))
                                        MetricCard("ENGINE", "READY", Mint, Modifier.weight(1f))
                                    }
                                    Spacer(Modifier.height(14.dp))
                                    GlassCard {
                                        Eyebrow("QUICK ACTION")
                                        Spacer(Modifier.height(8.dp))
                                        Text("Start an authorized assessment", color = Silver, fontWeight = FontWeight.SemiBold)
                                        Spacer(Modifier.height(5.dp))
                                        Text("Specify a target and its authorization reference to run the NOVA engine.", color = Muted, style = MaterialTheme.typography.bodySmall)
                                        Spacer(Modifier.height(14.dp))
                                        AccentButton("Open assessment workspace", Icons.Rounded.ArrowForward, Modifier.fillMaxWidth()) { page = 1 }
                                    }
                                    Spacer(Modifier.height(14.dp))
                                    OutputCard(output)
                                    Spacer(Modifier.height(14.dp))
                                    OutlinedButton(
                                        onClick = {
                                            scope.launch {
                                                busy = true
                                                output = apiCall(baseUrl, "/api/health", "GET", apiKey, null)
                                                health = if (output.startsWith("HTTP 200")) "ONLINE" else "UNAVAILABLE"
                                                busy = false
                                            }
                                        },
                                        modifier = Modifier.fillMaxWidth(),
                                        shape = RoundedCornerShape(12.dp),
                                        border = androidx.compose.foundation.BorderStroke(1.dp, Border)
                                    ) { Icon(Icons.Rounded.WifiTethering, null, tint = Purple); Spacer(Modifier.width(8.dp)); Text("Test API connection") }
                                }
                                1 -> {
                                    PageHeading("New assessment", "Run only against systems you own or have explicit permission to test.")
                                    GlassCard {
                                        Eyebrow("ASSESSMENT TARGET")
                                        Spacer(Modifier.height(8.dp))
                                        NovaField(target, { target = it }, "Domain or public IP", "example.com")
                                        Spacer(Modifier.height(14.dp))
                                        Eyebrow("AUTHORIZATION REFERENCE")
                                        Spacer(Modifier.height(8.dp))
                                        NovaField(reference, { reference = it }, "Owner approval / ticket", "approval-2027-001")
                                        Spacer(Modifier.height(10.dp))
                                        Text("A valid authorization reference is required before execution.", color = Muted, style = MaterialTheme.typography.bodySmall)
                                        Spacer(Modifier.height(18.dp))
                                        AccentButton(if (busy) "Assessment running…" else "Launch assessment", Icons.Rounded.PlayArrow, Modifier.fillMaxWidth(), enabled = !busy) {
                                            if (target.isBlank() || reference.trim().length < 3 || apiKey.isBlank()) {
                                                output = "Enter a target, authorization reference and API key in Connection."
                                                return@AccentButton
                                            }
                                            scope.launch {
                                                busy = true
                                                val body = JSONObject().put("target", target.trim())
                                                    .put("authorization_confirmed", true)
                                                    .put("authorization_reference", reference.trim())
                                                output = apiCall(baseUrl, "/api/assessments", "POST", apiKey, body)
                                                busy = false
                                                page = 2
                                            }
                                        }
                                    }
                                    Spacer(Modifier.height(14.dp))
                                    OutputCard(output)
                                }
                                2 -> {
                                    PageHeading("Assessment results", "Retrieve a saved assessment using its identifier.")
                                    GlassCard {
                                        Eyebrow("ASSESSMENT ID")
                                        Spacer(Modifier.height(8.dp))
                                        NovaField(assessmentId, { assessmentId = it }, "Assessment identifier", "Paste assessment ID")
                                        Spacer(Modifier.height(14.dp))
                                        AccentButton("Retrieve assessment", Icons.Rounded.Search, Modifier.fillMaxWidth(), enabled = !busy && assessmentId.isNotBlank()) {
                                            scope.launch {
                                                busy = true
                                                output = apiCall(baseUrl, "/api/assessments/$assessmentId", "GET", apiKey, null)
                                                busy = false
                                            }
                                        }
                                    }
                                    Spacer(Modifier.height(14.dp))
                                    OutputCard(output)
                                }
                                else -> {
                                    PageHeading("Connection", "Configure the authenticated NOVA API endpoint.")
                                    GlassCard {
                                        Eyebrow("API BASE URL")
                                        Spacer(Modifier.height(8.dp))
                                        NovaField(baseUrl, { baseUrl = it }, "API endpoint", "http://10.0.2.2:8000", KeyboardType.Uri)
                                        Spacer(Modifier.height(14.dp))
                                        Eyebrow("NOVA API KEY")
                                        Spacer(Modifier.height(8.dp))
                                        OutlinedTextField(
                                            value = apiKey, onValueChange = { apiKey = it },
                                            modifier = Modifier.fillMaxWidth(),
                                            placeholder = { Text("Enter API key", color = Muted) },
                                            singleLine = true, visualTransformation = PasswordVisualTransformation(),
                                            shape = RoundedCornerShape(12.dp), colors = novaFieldColors()
                                        )
                                        Spacer(Modifier.height(8.dp))
                                        Text("The API key stays in memory and is not saved to device storage.", color = Muted, style = MaterialTheme.typography.bodySmall)
                                        Spacer(Modifier.height(16.dp))
                                        AccentButton("Save API endpoint", Icons.Rounded.Save, Modifier.fillMaxWidth()) {
                                            baseUrl = baseUrl.trim().trimEnd('/')
                                            prefs.edit().putString("url", baseUrl).apply()
                                            output = "API URL saved on this device."
                                        }
                                        Spacer(Modifier.height(9.dp))
                                        OutlinedButton(
                                            onClick = {
                                                scope.launch {
                                                    busy = true
                                                    output = apiCall(baseUrl, "/api/health", "GET", apiKey, null)
                                                    health = if (output.startsWith("HTTP 200")) "ONLINE" else "UNAVAILABLE"
                                                    busy = false
                                                }
                                            },
                                            modifier = Modifier.fillMaxWidth(),
                                            shape = RoundedCornerShape(12.dp),
                                            border = androidx.compose.foundation.BorderStroke(1.dp, Border)
                                        ) { Text("Test connection", color = Silver) }
                                    }
                                    Spacer(Modifier.height(14.dp))
                                    OutputCard(output)
                                }
                            }
                            if (busy) {
                                Spacer(Modifier.height(12.dp))
                                LinearProgressIndicator(Modifier.fillMaxWidth().clip(CircleShape), color = Purple, trackColor = Raised)
                            }
                            Spacer(Modifier.height(20.dp))
                            Text("NOVA RECON X  •  WORKSTATION 2.1", color = Muted, style = MaterialTheme.typography.labelSmall, letterSpacing = 1.1.sp)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AmbientBackdrop() {
    Canvas(Modifier.fillMaxSize()) {
        drawRect(Ink)
        drawCircle(Brush.radialGradient(listOf(Purple.copy(alpha = .20f), PurpleDeep.copy(alpha = .075f), Color.Transparent)), size.width * .82f, Offset(size.width * .88f, size.height * .04f))
        drawCircle(Brush.radialGradient(listOf(PurpleDeep.copy(alpha = .13f), Color.Transparent)), size.width * .62f, Offset(size.width * .02f, size.height * .78f))
        // Soft, layered smoke ribbons inspired by the supplied Velaris reference.
        repeat(7) { layer ->
            val y = size.height * (.055f + layer * .012f)
            val path = androidx.compose.ui.graphics.Path().apply {
                moveTo(-size.width * .04f, y + 18.dp.toPx())
                cubicTo(size.width * .22f, y - 48.dp.toPx() - layer * 3.dp.toPx(),
                    size.width * .66f, y + 62.dp.toPx() + layer * 4.dp.toPx(),
                    size.width * 1.04f, y - 8.dp.toPx())
            }
            drawPath(path, Color(0xFFB8A0E8).copy(alpha = .025f + (6-layer) * .004f),
                style = androidx.compose.ui.graphics.drawscope.Stroke(width = (18-layer*1.6f).dp.toPx(), cap = androidx.compose.ui.graphics.StrokeCap.Round))
        }
    }
}

@Composable
private fun BrandHeader(health: String, busy: Boolean) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        Box(Modifier.size(42.dp).clip(RoundedCornerShape(14.dp)).background(Brush.linearGradient(listOf(Purple, PurpleDeep))), contentAlignment = Alignment.Center) {
            Icon(Icons.Rounded.Security, null, tint = Ink, modifier = Modifier.size(23.dp))
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text("NOVA", color = Silver, fontSize = 17.sp, fontWeight = FontWeight.Black, letterSpacing = 4.sp)
            Text("RECON X  /  MOBILE WORKSTATION", color = Muted, fontSize = 9.sp, letterSpacing = 1.2.sp)
        }
        Surface(color = if (busy) Purple.copy(alpha = .14f) else Mint.copy(alpha = .10f), shape = RoundedCornerShape(50), border = androidx.compose.foundation.BorderStroke(1.dp, if (busy) Purple.copy(alpha = .25f) else Mint.copy(alpha = .22f))) {
            Text(if (busy) "RUNNING" else "READY", modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp), color = if (busy) Purple else Mint, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = .8.sp)
        }
    }
}

@Composable
private fun HeroCard(onAssess: () -> Unit) {
    Box(Modifier.fillMaxWidth().height(192.dp).clip(RoundedCornerShape(18.dp)).background(Brush.linearGradient(listOf(Color(0xFF292039), Color(0xFF17151F), Color(0xFF111018))))) {
        Canvas(Modifier.fillMaxSize()) {
            drawCircle(Brush.radialGradient(listOf(Purple.copy(alpha = .22f), Color.Transparent)), size.width * .42f, Offset(size.width * .92f, size.height * .08f))
            drawCircle(Purple.copy(alpha = .13f), size.width * .22f, Offset(size.width * .92f, size.height * .08f), style = androidx.compose.ui.graphics.drawscope.Stroke(width = 1.2.dp.toPx()))
            drawCircle(Purple.copy(alpha = .08f), size.width * .30f, Offset(size.width * .92f, size.height * .08f), style = androidx.compose.ui.graphics.drawscope.Stroke(width = 1.dp.toPx()))
        }
        Column(Modifier.align(Alignment.CenterStart).padding(18.dp)) {
            Text("SECURITY INTELLIGENCE PLATFORM", color = Purple, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.2.sp)
            Spacer(Modifier.height(8.dp))
            Text("NOVA", color = Silver.copy(alpha = .92f), style = androidx.compose.ui.text.TextStyle(fontSize = 38.sp, fontWeight = FontWeight.Black, letterSpacing = 2.4.sp, drawStyle = androidx.compose.ui.graphics.drawscope.Stroke(width = 1.15f)), lineHeight = 40.sp)
            Text("RECON X", color = Purple, fontSize = 24.sp, fontWeight = FontWeight.ExtraBold, letterSpacing = 1.5.sp)
            Spacer(Modifier.height(8.dp))
            Text("Evidence-first. Authorization-led.", color = Muted, fontSize = 11.sp)
            Spacer(Modifier.height(12.dp))
            AccentButton("NEW ASSESSMENT", Icons.Rounded.ArrowForward, Modifier.width(178.dp), onClick = onAssess)
        }
    }
}

@Composable
private fun MetricCard(label: String, value: String, valueColor: Color, modifier: Modifier = Modifier) {
    GlassCard(modifier = modifier) {
        Eyebrow(label)
        Spacer(Modifier.height(11.dp))
        Text(value, color = valueColor, fontSize = 13.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun PageHeading(title: String, subtitle: String) {
    Text(title, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold, color = Silver)
    Spacer(Modifier.height(5.dp))
    Text(subtitle, color = Muted, style = MaterialTheme.typography.bodyMedium)
    Spacer(Modifier.height(18.dp))
}

@Composable
private fun Eyebrow(value: String) {
    Text(value, color = Muted, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold, letterSpacing = 1.25.sp)
}

@Composable
private fun GlassCard(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(modifier = modifier.fillMaxWidth(), color = Panel.copy(alpha = .96f), shape = RoundedCornerShape(16.dp), border = androidx.compose.foundation.BorderStroke(1.dp, Border.copy(alpha = .75f)), tonalElevation = 0.dp) {
        Column(Modifier.padding(16.dp), content = content)
    }
}

@Composable
private fun OutputCard(output: String) {
    GlassCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Eyebrow("ENGINE RESPONSE")
            Spacer(Modifier.weight(1f))
            Icon(Icons.Rounded.Terminal, null, tint = Purple, modifier = Modifier.size(17.dp))
        }
        Spacer(Modifier.height(10.dp))
        Surface(color = Ink.copy(alpha = .72f), shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
            Text(output, modifier = Modifier.padding(13.dp), color = Silver, style = MaterialTheme.typography.bodySmall, lineHeight = 18.sp)
        }
    }
}

@Composable
private fun NovaField(value: String, onValueChange: (String) -> Unit, label: String, placeholder: String, keyboardType: KeyboardType = KeyboardType.Text) {
    OutlinedTextField(
        value = value, onValueChange = onValueChange, modifier = Modifier.fillMaxWidth(),
        label = { Text(label, color = Muted) }, placeholder = { Text(placeholder, color = Muted.copy(alpha = .7f)) },
        singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        shape = RoundedCornerShape(12.dp), colors = novaFieldColors()
    )
}

@Composable
private fun novaFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = Purple, unfocusedBorderColor = Border,
    focusedLabelColor = Purple, unfocusedLabelColor = Muted, cursorColor = Purple,
    focusedTextColor = Silver, unfocusedTextColor = Silver,
    focusedContainerColor = Raised.copy(alpha = .55f), unfocusedContainerColor = Raised.copy(alpha = .40f)
)

@Composable
private fun AccentButton(label: String, icon: androidx.compose.ui.graphics.vector.ImageVector, modifier: Modifier = Modifier, enabled: Boolean = true, onClick: () -> Unit) {
    Button(
        onClick = onClick, enabled = enabled, modifier = modifier.height(44.dp),
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Purple, contentColor = Ink, disabledContainerColor = Purple.copy(alpha = .35f), disabledContentColor = Ink.copy(alpha = .6f)),
        elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp, pressedElevation = 1.dp)
    ) {
        Icon(icon, null, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(8.dp))
        Text(label, fontWeight = FontWeight.Bold, fontSize = 12.sp, letterSpacing = .35.sp)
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
            "Connection error: " + (e.message ?: "unknown error")
        }
    }
