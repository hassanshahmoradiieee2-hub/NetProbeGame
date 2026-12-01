package com.netprobe.gametest

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Bundle
import android.text.InputType
import android.widget.*
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.*

class MainActivity : Activity() {
    private val targets = ArrayList<Target>()
    private val results = LinkedHashMap<String, Result>()
    private lateinit var list: LinearLayout
    private lateinit var status: TextView
    private lateinit var ipView: TextView
    private var sourceIp = "?"
    private var netType = "?"
    private var running = false
    private val reqImport = 1
    private val reqExport = 2
    private val samples = 20

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun key(t: Target) = "${t.name}|${t.host}|${t.port}|${t.proto}"

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        load()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0B1220"))
            setPadding(dp(14), dp(34), dp(14), dp(10))
        }
        root.addView(TextView(this).apply {
            text = "NetProbe Game"; textSize = 24f; setTextColor(Color.parseColor("#00E5FF"))
            setTypeface(null, Typeface.BOLD)
        })
        ipView = TextView(this).apply { text = "Source IP: ..."; setTextColor(Color.LTGRAY); textSize = 12f }
        root.addView(ipView)
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        fun btn(txt: String, f: () -> Unit) = Button(this).apply {
            text = txt; isAllCaps = false; setOnClickListener { f() }
        }.also { row.addView(it, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)) }
        btn("Add") { addDialog() }
        btn("Import CSV") { pick(reqImport) }
        btn("Export CSV") { pick(reqExport) }
        root.addView(row)
        root.addView(Button(this).apply {
            text = "Run all tests"; isAllCaps = false; setOnClickListener { runAll() }
        })
        status = TextView(this).apply { text = "Ready"; setTextColor(Color.LTGRAY); textSize = 12f }
        root.addView(status)
        list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(ScrollView(this).apply { addView(list) },
            LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
        render()
    }

    private fun fmt(d: Double) = String.format(Locale.US, "%.1f", d)

    private fun render() {
        list.removeAllViews()
        if (targets.isEmpty()) {
            list.addView(TextView(this).apply {
                text = "No targets yet.\nAdd one, or import a CSV with lines:\nname,host,port,proto,sni\nproto = TCP | UDP | TLS"
                setTextColor(Color.GRAY)
            })
        }
        for (t in targets) {
            val r = results[key(t)]
            val tv = TextView(this).apply {
                setPadding(dp(12), dp(10), dp(12), dp(10)); setTextColor(Color.WHITE)
                setBackgroundColor(Color.parseColor("#14213A"))
                text = buildString {
                    append("${t.name}\n${t.host}:${t.port}  [${t.proto}]")
                    if (r != null) {
                        append("\n${r.verdict}")
                        append("\navg ${fmt(r.avg)} ms  min ${fmt(r.min)}  max ${fmt(r.max)}  jitter ${fmt(r.jitter)}")
                        append("\nloss ${fmt(r.lossPct)}%  ip ${r.resolvedIp}")
                        if (t.proto == "TLS") append("\nTLS sni:${r.tlsSni}  neutral:${r.tlsNeutral}")
                    }
                }
                setOnLongClickListener {
                    AlertDialog.Builder(this@MainActivity).setTitle("Delete ${t.name}?")
                        .setPositiveButton("Delete") { _, _ -> targets.remove(t); save(); render() }
                        .setNegativeButton("Cancel", null).show()
                    true
                }
            }
            val lp = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(8) }
            list.addView(tv, lp)
            if (r != null) {
                val c = when {
                    r.verdict == "OK" -> "#00E676"
                    r.verdict.startsWith("UDP_NO") -> "#FFD54F"
                    else -> "#FF5252"
                }
                tv.setTextColor(Color.parseColor(c))
            }
        }
    }

    private fun runAll() {
        if (running || targets.isEmpty()) return
        running = true
        Thread {
            fetchInfo()
            for (t in targets.toList()) {
                val r = Tester.run(t, samples) { p -> runOnUiThread { status.text = p } }
                results[key(t)] = r
                runOnUiThread { render() }
            }
            runOnUiThread { running = false; status.text = "Done" }
        }.start()
    }

    private fun fetchInfo() {
        val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = cm.getNetworkCapabilities(cm.activeNetwork)
        netType = when {
            caps == null -> "None"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WiFi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Mobile"
            else -> "Other"
        }
        sourceIp = try {
            val c = URL("https://api.ipify.org").openConnection() as HttpURLConnection
            c.connectTimeout = 4000; c.readTimeout = 4000
            c.inputStream.bufferedReader().readText().trim()
        } catch (e: Exception) { "unknown" }
        runOnUiThread { ipView.text = "Source IP: $sourceIp   Network: $netType" }
    }

    private fun addDialog() {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(8), dp(20), 0)
        }
        fun et(h: String, type: Int = InputType.TYPE_CLASS_TEXT) =
            EditText(this).apply { hint = h; inputType = type }.also { box.addView(it) }
        val n = et("Name (e.g. Fortnite match)")
        val h = et("Host or IP")
        val p = et("Port", InputType.TYPE_CLASS_NUMBER)
        val sp = Spinner(this)
        sp.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, arrayOf("TCP", "UDP", "TLS"))
        box.addView(sp)
        val s = et("SNI (optional, TLS only)")
        AlertDialog.Builder(this).setTitle("Add target").setView(box)
            .setPositiveButton("Add") { _, _ ->
                val port = p.text.toString().toIntOrNull()
                val host = h.text.toString().trim()
                if (host.isNotEmpty() && port != null) {
                    targets.add(Target(n.text.toString().ifBlank { host }, host, port,
                        sp.selectedItem.toString(), s.text.toString().trim()))
                    save(); render()
                }
            }.setNegativeButton("Cancel", null).show()
    }

    private fun pick(code: Int) {
        if (code == reqImport) {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "*/*"
            }, code)
        } else {
            val stamp = SimpleDateFormat("yyyyMMdd_HHmm", Locale.US).format(Date())
            startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "text/csv"
                putExtra(Intent.EXTRA_TITLE, "netprobe_$stamp.csv")
            }, code)
        }
    }

    override fun onActivityResult(req: Int, res: Int, data: Intent?) {
        super.onActivityResult(req, res, data)
        val uri = data?.data ?: return
        if (res != RESULT_OK) return
        try {
            if (req == reqImport) {
                contentResolver.openInputStream(uri)?.bufferedReader()?.useLines { lines ->
                    for (line in lines) {
                        val p = line.split(",").map { it.trim() }
                        val port = p.getOrNull(2)?.toIntOrNull() ?: continue
                        if (p[1].isEmpty()) continue
                        val proto = p.getOrElse(3) { "TCP" }.uppercase().ifBlank { "TCP" }
                        targets.add(Target(p[0].ifBlank { p[1] }, p[1], port, proto, p.getOrElse(4) { "" }))
                    }
                }
                save(); render()
            } else if (req == reqExport) {
                contentResolver.openOutputStream(uri)?.use { it.write(buildCsv().toByteArray()) }
                Toast.makeText(this, "CSV saved", Toast.LENGTH_SHORT).show()
            }
        } catch (e: Exception) {
            Toast.makeText(this, "Error: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun q(s: String) = "\"" + s.replace("\"", "\"\"") + "\""

    private fun buildCsv(): String {
        val sb = StringBuilder("\uFEFF")
        sb.append("time,source_ip,network,name,host,resolved_ip,port,proto,samples,success,loss_pct,min_ms,avg_ms,max_ms,jitter_ms,tls_sni,tls_neutral,main_failure,verdict\n")
        val now = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
        for (r in results.values) {
            val t = r.target
            sb.append(listOf(now, sourceIp, netType, q(t.name), q(t.host), r.resolvedIp, t.port, t.proto,
                r.samples, r.ok, fmt(r.lossPct), fmt(r.min), fmt(r.avg), fmt(r.max), fmt(r.jitter),
                r.tlsSni, r.tlsNeutral, r.failKind, r.verdict).joinToString(",")).append("\n")
        }
        return sb.toString()
    }

    private fun save() {
        getSharedPreferences("np", MODE_PRIVATE).edit().putString("t",
            targets.joinToString("\n") { "${it.name}\t${it.host}\t${it.port}\t${it.proto}\t${it.sni}" }).apply()
    }

    private fun load() {
        val s = getSharedPreferences("np", MODE_PRIVATE).getString("t", "") ?: ""
        for (l in s.split("\n")) {
            val p = l.split("\t")
            if (p.size >= 5) targets.add(Target(p[0], p[1], p[2].toIntOrNull() ?: continue, p[3], p[4]))
        }
    }
}
