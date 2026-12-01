package com.netprobe.gametest

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Bundle
import android.text.InputType
import android.widget.*
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.text.SimpleDateFormat
import java.util.*

class MainActivity : Activity() {
    private class Run(
        val time: String, val host: String, val port: Int, var ip: String,
        val src: String, val net: String, val rows: ArrayList<Row> = ArrayList()
    )

    private val runs = ArrayList<Run>()
    private lateinit var etHost: EditText
    private lateinit var etPort: EditText
    private lateinit var etSni: EditText
    private lateinit var etN: EditText
    private lateinit var cbDns: CheckBox
    private lateinit var cbTcp: CheckBox
    private lateinit var cbUdp: CheckBox
    private lateinit var cbTls: CheckBox
    private lateinit var results: LinearLayout
    private lateinit var status: TextView
    private lateinit var ipView: TextView
    private var sourceIp = "?"
    private var netType = "?"
    private var running = false
    private val reqExport = 2

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun fmt(d: Double) = String.format(Locale.US, "%.1f", d)

    private fun field(h: String, type: Int = InputType.TYPE_CLASS_TEXT, txt: String = ""): EditText =
        EditText(this).apply {
            this.hint = h; inputType = type; setText(txt)
            setTextColor(Color.WHITE); setHintTextColor(Color.GRAY)
        }

    private fun cb(label: String): CheckBox = CheckBox(this).apply {
        text = label; isChecked = true; setTextColor(Color.WHITE); textSize = 14f
    }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        val prefs = getSharedPreferences("np", MODE_PRIVATE)
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(34), dp(14), dp(20))
        }
        col.addView(TextView(this).apply {
            text = "NetProbe Game"; textSize = 24f
            setTextColor(Color.parseColor("#00E5FF")); setTypeface(null, Typeface.BOLD)
        })
        ipView = TextView(this).apply { text = "Source IP: -"; setTextColor(Color.LTGRAY); textSize = 12f }
        col.addView(ipView)

        etHost = field("Destination IP or domain", txt = prefs.getString("host", "") ?: "")
        etPort = field("Port", InputType.TYPE_CLASS_NUMBER, prefs.getString("port", "") ?: "")
        val hp = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        hp.addView(etHost, LinearLayout.LayoutParams(0, -2, 3f))
        hp.addView(etPort, LinearLayout.LayoutParams(0, -2, 1f))
        col.addView(hp)
        etSni = field("SNI (optional, for TLS test)", txt = prefs.getString("sni", "") ?: "")
        col.addView(etSni)
        etN = field("Samples", InputType.TYPE_CLASS_NUMBER, prefs.getString("n", "20") ?: "20")
        col.addView(etN)

        col.addView(TextView(this).apply {
            text = "Tests to run:"; setTextColor(Color.parseColor("#00E5FF")); setPadding(0, dp(10), 0, 0)
        })
        cbDns = cb("DNS resolve: time and IPs (domains only)")
        cbTcp = cb("TCP ping: latency, jitter, packet loss")
        cbUdp = cb("UDP probe: replies / ICMP unreachable / silence")
        cbTls = cb("TLS + SNI check: detects DPI / SNI filtering (e.g. port 443)")
        for (c in listOf(cbDns, cbTcp, cbUdp, cbTls)) col.addView(c)

        col.addView(Button(this).apply {
            text = "Run selected tests"; isAllCaps = false; setOnClickListener { runTests() }
        })
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(Button(this).apply {
            text = "Export CSV"; isAllCaps = false; setOnClickListener { exportCsv() }
        }, LinearLayout.LayoutParams(0, -2, 1f))
        row.addView(Button(this).apply {
            text = "Clear"; isAllCaps = false
            setOnClickListener { runs.clear(); render() }
        }, LinearLayout.LayoutParams(0, -2, 1f))
        col.addView(row)
        status = TextView(this).apply { text = "Ready"; setTextColor(Color.LTGRAY); textSize = 12f }
        col.addView(status)
        results = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        col.addView(results)

        setContentView(ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#0B1220")); addView(col)
        })
    }

    private fun verdictColor(v: String) = when {
        v == "OK" -> "#00E676"
        v == "SKIPPED" -> "#90A4AE"
        v.startsWith("NO_RESPONSE") -> "#FFD54F"
        else -> "#FF5252"
    }

    private fun render() {
        results.removeAllViews()
        for (run in runs) {
            results.addView(TextView(this).apply {
                text = "${run.time}   ${run.host}:${run.port}   (${run.ip})"
                setTextColor(Color.parseColor("#00E5FF")); setPadding(0, dp(14), 0, 0)
            })
            for (r in run.rows) {
                val tv = TextView(this).apply {
                    setPadding(dp(12), dp(8), dp(12), dp(8))
                    setBackgroundColor(Color.parseColor("#14213A"))
                    setTextColor(Color.parseColor(verdictColor(r.verdict)))
                    text = buildString {
                        append("${r.test}: ${r.verdict}\n${r.detail}")
                        if (r.hasStats) {
                            append("\navg ${fmt(r.avg)} ms  min ${fmt(r.min)}  max ${fmt(r.max)}")
                            append("\njitter ${fmt(r.jitter)} ms  loss ${fmt(r.loss)}%")
                        }
                    }
                }
                results.addView(tv, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(6) })
            }
        }
    }

    private fun runTests() {
        if (running) return
        val host = etHost.text.toString().trim()
        val port = etPort.text.toString().toIntOrNull()
        if (host.isEmpty() || port == null || port !in 1..65535) {
            Toast.makeText(this, "Enter a valid IP/domain and port", Toast.LENGTH_SHORT).show()
            return
        }
        val n = (etN.text.toString().toIntOrNull() ?: 20).coerceIn(1, 200)
        val sni = etSni.text.toString().trim()
        getSharedPreferences("np", MODE_PRIVATE).edit()
            .putString("host", host).putString("port", port.toString())
            .putString("sni", sni).putString("n", n.toString()).apply()
        val doDns = cbDns.isChecked
        val doTcp = cbTcp.isChecked
        val doUdp = cbUdp.isChecked
        val doTls = cbTls.isChecked
        running = true
        Thread {
            try {
                fetchInfo()
                val time = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
                val run = Run(time, host, port, "", sourceIp, netType)
                runs.add(0, run)
                fun add(r: Row) { run.rows.add(r); runOnUiThread { render() } }
                val prog = { p: String -> runOnUiThread { status.text = p } }
                val (dnsRow, addr) = Tester.dns(host)
                if (doDns || addr == null) add(dnsRow)
                if (addr == null) return@Thread
                run.ip = addr.hostAddress ?: ""
                if (doTcp) add(Tester.tcpPing(addr, port, n, prog))
                if (doUdp) add(Tester.udpProbe(addr, port, n, prog))
                if (doTls) add(Tester.tlsCheck(addr, port, host, sni, prog))
                runOnUiThread { render() }
            } finally {
                runOnUiThread { running = false; status.text = "Done" }
            }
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

    private fun exportCsv() {
        if (runs.isEmpty()) {
            Toast.makeText(this, "No results yet", Toast.LENGTH_SHORT).show()
            return
        }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmm", Locale.US).format(Date())
        startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE); type = "text/csv"
            putExtra(Intent.EXTRA_TITLE, "netprobe_$stamp.csv")
        }, reqExport)
    }

    override fun onActivityResult(req: Int, res: Int, data: Intent?) {
        super.onActivityResult(req, res, data)
        val uri = data?.data ?: return
        if (res != RESULT_OK || req != reqExport) return
        try {
            contentResolver.openOutputStream(uri)?.use { it.write(buildCsv().toByteArray()) }
            Toast.makeText(this, "CSV saved", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            Toast.makeText(this, "Error: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun q(s: String) = "\"" + s.replace("\"", "\"\"") + "\""

    private fun buildCsv(): String {
        val sb = StringBuilder("\uFEFF")
        sb.append("time,source_ip,network,host,port,resolved_ip,test,verdict,loss_pct,min_ms,avg_ms,max_ms,jitter_ms,detail\n")
        for (run in runs.reversed()) {
            for (r in run.rows) {
                sb.append(listOf(run.time, run.src, run.net, q(run.host), run.port, run.ip, r.test, r.verdict,
                    fmt(r.loss), fmt(r.min), fmt(r.avg), fmt(r.max), fmt(r.jitter), q(r.detail))
                    .joinToString(",")).append("\n")
            }
        }
        return sb.toString()
    }
}
