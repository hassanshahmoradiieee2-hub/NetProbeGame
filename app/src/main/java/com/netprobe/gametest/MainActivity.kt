
package com.netprobe.gametest

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.text.InputType
import android.widget.*
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.text.SimpleDateFormat
import java.util.*

class MainActivity : Activity() {

    private class Run(
        val time: String,
        val host: String,
        val port: Int,
        var ip: String = "",
        val rows: ArrayList<Row> = ArrayList()
    )

    private val runs = ArrayList<Run>()

    private lateinit var scroll: ScrollView
    private lateinit var etUdpIp: EditText
    private lateinit var etUdpPort: EditText
    private lateinit var etUdpN: EditText
    private lateinit var etUdpPayload: EditText
    private lateinit var etTcpHost: EditText
    private lateinit var etTcpPort: EditText
    private lateinit var etTcpN: EditText
    private lateinit var cbDns: CheckBox
    private lateinit var cbTcp: CheckBox
    private lateinit var etSniDomain: EditText
    private lateinit var etSniIp: EditText
    private lateinit var etSniPort: EditText
    private lateinit var results: LinearLayout
    private lateinit var status: TextView

    private var running = false
    private var fa = true

    private val reqExport = 2
    private val reqImport = 3

    private val cyan = Color.parseColor("#00E5FF")

    private fun dp(v: Int) =
        (v * resources.displayMetrics.density).toInt()

    private fun fmt(d: Double) =
        String.format(Locale.US, "%.1f", d)

    private fun toast(s: String) =
        Toast.makeText(this, s, Toast.LENGTH_SHORT).show()

    private fun setStatus(s: String) =
        runOnUiThread { status.text = s }

    private fun field(
        h: String,
        type: Int = InputType.TYPE_CLASS_TEXT,
        txt: String = ""
    ): EditText =
        EditText(this).apply {
            hint = h
            inputType = type
            setText(txt)
            setTextColor(Color.WHITE)
            setHintTextColor(Color.GRAY)
        }

    private fun cb(label: String): CheckBox =
        CheckBox(this).apply {
            text = label
            isChecked = true
            setTextColor(Color.WHITE)
            textSize = 14f
        }

    private fun card(title: String): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(10), dp(12), dp(10))
            setBackgroundColor(Color.parseColor("#101A30"))

            addView(TextView(this@MainActivity).apply {
                text = title
                textSize = 16f
                setTextColor(cyan)
                setTypeface(null, Typeface.BOLD)
            })
        }

    private fun hostPortRow(
        host: EditText,
        port: EditText
    ): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(host, LinearLayout.LayoutParams(0, -2, 3f))
            addView(port, LinearLayout.LayoutParams(0, -2, 1f))
        }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)

        val prefs = getSharedPreferences("np", MODE_PRIVATE)

        fun pv(k: String, d: String = "") =
            prefs.getString(k, d) ?: d

        fa = pv("lang", "fa") == "fa"

        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(34), dp(14), dp(20))
        }

        val head = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }

        head.addView(TextView(this).apply {
            text = "NetProbe Game"
            textSize = 24f
            setTextColor(cyan)
            setTypeface(null, Typeface.BOLD)
        }, LinearLayout.LayoutParams(0, -2, 1f))

        head.addView(Button(this).apply {
            isAllCaps = false
            text = if (fa) "English" else "فارسی"

            setOnClickListener {
                fa = !fa
                text = if (fa) "English" else "فارسی"

                getSharedPreferences("np", MODE_PRIVATE)
                    .edit()
                    .putString("lang", if (fa) "fa" else "en")
                    .apply()

                render()
            }
        })

        col.addView(head)

        val lp = {
            LinearLayout.LayoutParams(-1, -2).apply {
                topMargin = dp(12)
            }
        }

        // UDP TEST

        val c1 = card("1) UDP test")

        etUdpIp = field("Destination IP", txt = pv("udpIp"))
        etUdpPort = field(
            "Port",
            InputType.TYPE_CLASS_NUMBER,
            pv("udpPort")
        )

        c1.addView(hostPortRow(etUdpIp, etUdpPort))

        etUdpN = field(
            "Samples",
            InputType.TYPE_CLASS_NUMBER,
            pv("udpN", "20")
        )

        c1.addView(etUdpN)

        etUdpPayload = field(
            "Payload hex (optional)",
            txt = pv("udpPayload")
        )

        c1.addView(etUdpPayload)

        c1.addView(Button(this).apply {
            text = "Run UDP test"
            isAllCaps = false
            setOnClickListener { runUdp() }
        })

        col.addView(c1, lp())

        // TCP AND DNS TEST

        val c2 = card("2) TCP ping / DNS")

        etTcpHost = field("IP or domain", txt = pv("tcpHost"))

        etTcpPort = field(
            "Port",
            InputType.TYPE_CLASS_NUMBER,
            pv("tcpPort")
        )

        c2.addView(hostPortRow(etTcpHost, etTcpPort))

        etTcpN = field(
            "Samples",
            InputType.TYPE_CLASS_NUMBER,
            pv("tcpN", "20")
        )

        c2.addView(etTcpN)

        cbDns = cb("DNS resolve: time and IPs (domains only)")
        cbTcp = cb("TCP ping: latency, jitter, packet loss")

        c2.addView(cbDns)
        c2.addView(cbTcp)

        c2.addView(Button(this).apply {
            text = "Run TCP / DNS test"
            isAllCaps = false
            setOnClickListener { runTcp() }
        })

        col.addView(c2, lp())

        // SNI TEST

        val c3 = card("3) SNI / DPI test (TLS)")

        etSniDomain = field(
            "Domain / SNI (e.g. example.com)",
            txt = pv("sniDomain")
        )

        c3.addView(etSniDomain)

        etSniIp = field(
            "Destination IP (optional, empty = resolve domain)",
            txt = pv("sniIp")
        )

        c3.addView(etSniIp)

        etSniPort = field(
            "Port (default 443)",
            InputType.TYPE_CLASS_NUMBER,
            pv("sniPort", "443")
        )

        c3.addView(etSniPort)

        c3.addView(Button(this).apply {
            text = "Run SNI test"
            isAllCaps = false
            setOnClickListener { runSni() }
        })

        col.addView(c3, lp())

        // ACTION BUTTONS

        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }

        row.addView(Button(this).apply {
            text = "Import pcap"
            isAllCaps = false
            setOnClickListener { pickPcap() }
        }, LinearLayout.LayoutParams(0, -2, 1f))

        row.addView(Button(this).apply {
            text = "Export CSV"
            isAllCaps = false
            setOnClickListener { exportCsv() }
        }, LinearLayout.LayoutParams(0, -2, 1f))

        row.addView(Button(this).apply {
            text = "Clear"
            isAllCaps = false
            setOnClickListener {
                runs.clear()
                render()
            }
        }, LinearLayout.LayoutParams(0, -2, 1f))

        col.addView(row, lp())

        status = TextView(this).apply {
            text = "Ready"
            setTextColor(Color.LTGRAY)
            textSize = 12f
        }

        col.addView(status)

        results = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

        col.addView(results)

        scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#0B1220"))
            addView(col)
        }

        setContentView(scroll)
    }

    private fun savePrefs() {
        fun t(e: EditText) = e.text.toString().trim()

        getSharedPreferences("np", MODE_PRIVATE)
            .edit()
            .putString("udpIp", t(etUdpIp))
            .putString("udpPort", t(etUdpPort))
            .putString("udpN", t(etUdpN))
            .putString("udpPayload", t(etUdpPayload))
            .putString("tcpHost", t(etTcpHost))
            .putString("tcpPort", t(etTcpPort))
            .putString("tcpN", t(etTcpN))
            .putString("sniDomain", t(etSniDomain))
            .putString("sniIp", t(etSniIp))
            .putString("sniPort", t(etSniPort))
            .apply()
    }

    private fun verdictColor(v: String) = when (v) {
        "OK", "NO_PROBLEM_FOUND", "ALL_OK", "WORKING" -> "#00E676"

        "SKIPPED", "INFO", "INBOUND_ONLY" -> "#90A4AE"

        "NO_RESPONSE_INCONCLUSIVE", "FEW_PACKETS",
        "MINOR_ISSUES_ONLY", "SERVER_CLOSED_AFTER_CLIENTHELLO",
        "TLS_RESET_BY_SERVER", "TLS_ALERT",
        "UDP_STALLS", "UDP_NO_REPLY", "DNS_NXDOMAIN" -> "#FFD54F"

        else -> "#FF5252"
    }

    private fun rowText(r: Row): String = buildString {
        append("${r.test}: ${r.verdict}\n")

        if (fa) {
            if (r.detailFa.isNotEmpty()) {
                append(r.detailFa)
            } else {
                val m = Fa.verdict(r.verdict)
                if (m.isNotEmpty()) append(m).append("\n")
                append(r.detail)
            }

            if (r.hasStats) {
                append("\nمیانگین ${fmt(r.avg)} میلی‌ثانیه، کمینه ${fmt(r.min)}، بیشینه ${fmt(r.max)}")
                append("\njitter ${fmt(r.jitter)} میلی‌ثانیه، از دست رفتن ${fmt(r.loss)}٪")
            }
        } else {
            append(r.detail)

            if (r.hasStats) {
                append("\navg ${fmt(r.avg)} ms  min ${fmt(r.min)}  max ${fmt(r.max)}")
                append("\njitter ${fmt(r.jitter)} ms  loss ${fmt(r.loss)}%")
            }
        }
    }

    private fun render() {
        results.removeAllViews()

        for (run in runs) {
            val head =
                (if (run.port == 0) run.host else "${run.host}:${run.port}") +
                (if (run.ip.isNotEmpty()) "   (${run.ip})" else "")

            results.addView(TextView(this).apply {
                text = "${run.time}   $head"
                setTextColor(cyan)
                setPadding(0, dp(14), 0, 0)
            })

            for (r in run.rows) {
                val tv = TextView(this).apply {
                    setPadding(dp(12), dp(8), dp(12), dp(8))
                    setBackgroundColor(Color.parseColor("#14213A"))
                    setTextColor(Color.parseColor(verdictColor(r.verdict)))
                    text = rowText(r)

                    if (r.tgtIp.isNotEmpty()) {
                        setOnClickListener { useTarget(r) }
                    }
                }

                results.addView(
                    tv,
                    LinearLayout.LayoutParams(-1, -2).apply {
                        topMargin = dp(6)
                    }
                )
            }
        }
    }

    private fun useTarget(r: Row) {
        when (r.proto.uppercase(Locale.ROOT)) {

            "UDP" -> {
                etUdpIp.setText(r.tgtIp)
                etUdpPort.setText(r.tgtPort.toString())

                if (r.payloadHex.isNotEmpty()) {
                    etUdpPayload.setText(r.payloadHex)
                }

                scroll.smoothScrollTo(0, 0)

                toast(
                    if (fa) "مقصد در کارت تست UDP بارگذاری شد"
                    else "Target loaded into UDP test"
                )

                return
            }

            "TLS", "SNI" -> {
                etSniDomain.setText(r.tgtHost.ifBlank { r.tgtIp })
                etSniIp.setText(r.tgtIp)
                etSniPort.setText(r.tgtPort.toString())

                scroll.smoothScrollTo(0, 0)

                toast(
                    if (fa) "دامنه و مقصد در کارت SNI بارگذاری شد"
                    else "Target loaded into SNI test"
                )

                return
            }

            "TCP" -> {
                etTcpHost.setText(r.tgtIp)
                etTcpPort.setText(r.tgtPort.toString())
            }

            else -> {
                toast(
                    if (fa) "نوع تست برای این ردیف مشخص نیست"
                    else "No manual test is mapped to this row"
                )
                return
            }
        }

        scroll.smoothScrollTo(0, 0)

        toast(
            if (fa) "مقصد در کارت تست TCP بارگذاری شد"
            else "Target loaded into TCP test"
        )
    }

    private fun post(run: Run, r: Row) {
        runOnUiThread {
            run.rows.add(r)
            render()
        }
    }

    private fun launch(
        host: String,
        port: Int,
        body: (Run) -> Unit
    ) {
        if (running) return

        running = true

        val t = SimpleDateFormat(
            "yyyy-MM-dd HH:mm:ss",
            Locale.US
        ).format(Date())

        val run = Run(t, host, port)

        runs.add(0, run)
        render()

        Thread {
            try {
                body(run)
            } finally {
                runOnUiThread {
                    running = false
                    status.text = "Done"
                }
            }
        }.start()
    }

    private fun resolve(
        run: Run,
        host: String,
        showRow: Boolean
    ): InetAddress? {
        val (row, addr) = Tester.dns(host)

        if (showRow || addr == null) {
            post(run, row)
        }

        if (addr != null) {
            run.ip = addr.hostAddress ?: ""
        }

        return addr
    }

    private fun runUdp() {
        if (running) return

        val host = etUdpIp.text.toString().trim()
        val port = etUdpPort.text.toString().toIntOrNull()

        if (host.isEmpty() || port == null || port !in 1..65535) {
            toast("Enter destination IP and port")
            return
        }

        val n = (
            etUdpN.text.toString().toIntOrNull() ?: 20
        ).coerceIn(1, 200)

        val hex = etUdpPayload.text.toString()
            .filter { it.isLetterOrDigit() }

        val payload: ByteArray =
            if (hex.isEmpty()) {
                ByteArray(32) { it.toByte() }
            } else {
                if (
                    hex.length % 2 != 0 ||
                    !hex.all { it in "0123456789abcdefABCDEF" }
                ) {
                    toast("Payload must be valid hex")
                    return
                }

                ByteArray(hex.length / 2) {
                    hex.substring(it * 2, it * 2 + 2)
                        .toInt(16).toByte()
                }
            }

        savePrefs()

        launch(host, port) { run ->
            val addr = resolve(run, host, false) ?: return@launch

            post(
                run,
                Tester.udpProbe(addr, port, n, payload) { p ->
                    setStatus(p)
                }
            )
        }
    }

    private fun runTcp() {
        if (running) return

        val host = etTcpHost.text.toString().trim()
        val port = etTcpPort.text.toString().toIntOrNull()

        if (host.isEmpty() || port == null || port !in 1..65535) {
            toast("Enter IP/domain and port")
            return
        }

        val doDns = cbDns.isChecked
        val doTcp = cbTcp.isChecked

        if (!doDns && !doTcp) {
            toast("Select at least one test")
            return
        }

        val n = (
            etTcpN.text.toString().toIntOrNull() ?: 20
        ).coerceIn(1, 200)

        savePrefs()

        launch(host, port) { run ->
            val addr = resolve(run, host, doDns) ?: return@launch

            if (doTcp) {
                post(
                    run,
                    Tester.tcpPing(addr, port, n) { p ->
                        setStatus(p)
                    }
                )
            }
        }
    }

    private fun runSni() {
        if (running) return

        val domain = etSniDomain.text.toString().trim()

        if (domain.isEmpty()) {
            toast("Enter a domain")
            return
        }

        val ipText = etSniIp.text.toString().trim()
        val port = etSniPort.text.toString().toIntOrNull() ?: 443

        if (port !in 1..65535) {
            toast("Invalid port")
            return
        }

        savePrefs()

        launch(domain, port) { run ->
            val addr: InetAddress =
                if (ipText.isNotEmpty()) {
                    try {
                        InetAddress.getByName(ipText)
                    } catch (e: Exception) {
                        post(
                            run,
                            Row("DNS", "DNS_FAIL", "invalid destination IP")
                        )
                        return@launch
                    }
                } else {
                    resolve(run, domain, true) ?: return@launch
                }

            run.ip = addr.hostAddress ?: ""

            post(
                run,
                Tester.tlsCheck(addr, port, domain, domain) { p ->
                    setStatus(p)
                }
            )
        }
    }

    private fun pickPcap() {
        startActivityForResult(
            Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
            },
            reqImport
        )
    }

    private fun readCapped(
        uri: Uri,
        cap: Int
    ): ByteArray? {
        contentResolver.openInputStream(uri)?.use { ins ->
            val bos = ByteArrayOutputStream()
            val buf = ByteArray(65536)
            var total = 0

            while (true) {
                val n = ins.read(buf)

                if (n < 0) break

                total += n

                if (total > cap) return null

                bos.write(buf, 0, n)
            }

            return bos.toByteArray()
        }

        return null
    }

    private fun importPcap(uri: Uri) {
        val name =
            uri.lastPathSegment?.substringAfterLast('/') ?: "capture"

        launch(name, 0) { run ->
            try {
                setStatus("Reading capture...")

                val bytes = readCapped(uri, 60 * 1024 * 1024)

                if (bytes == null) {
                    post(
                        run,
                        Row(
                            "CAPTURE",
                            "ERROR",
                            "cannot read the file, or it is larger than 60 MB (trim it in Wireshark)",
                            detailFa = "فایل خوانده نشد یا بزرگ‌تر از ۶۰ مگابایت است (در Wireshark کوتاهش کنید)."
                        )
                    )
                    return@launch
                }

                setStatus("Analyzing capture...")

                val pk = Pcap.parse(bytes)

                if (pk.isEmpty()) {
                    post(
                        run,
                        Row(
                            "CAPTURE",
                            "ERROR",
                            "no IPv4/IPv6 UDP or TCP packets found (unsupported format?)",
                            detailFa = "هیچ بسته‌ی IPv4/IPv6 از نوع UDP یا TCP پیدا نشد (شاید فرمت پشتیبانی نمی‌شود)."
                        )
                    )
                    return@launch
                }

                val rows = Diagnose.run(pk) + Pcap.analyze(pk)

                runOnUiThread {
                    run.rows.addAll(rows)
                    render()
                }

            } catch (e: Throwable) {
                post(
                    run,
                    Row(
                        "CAPTURE",
                        "ERROR",
                        e.message ?: e.javaClass.simpleName
                    )
                )
            }
        }
    }

    private fun exportCsv() {
        if (runs.isEmpty()) {
            toast("No results yet")
            return
        }

        val stamp = SimpleDateFormat(
            "yyyyMMdd_HHmm",
            Locale.US
        ).format(Date())

        startActivityForResult(
            Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "text/csv"
                putExtra(
                    Intent.EXTRA_TITLE,
                    "netprobe_$stamp.csv"
                )
            },
            reqExport
        )
    }

    override fun onActivityResult(
        req: Int,
        res: Int,
        data: Intent?
    ) {
        super.onActivityResult(req, res, data)

        val uri = data?.data ?: return

        if (res != RESULT_OK) return

        if (req == reqImport) {
            importPcap(uri)
            return
        }

        if (req != reqExport) return

        try {
            contentResolver.openOutputStream(uri)?.use {
                it.write(buildCsv().toByteArray(Charsets.UTF_8))
            }

            toast("CSV saved")

        } catch (e: Exception) {
            Toast.makeText(
                this,
                "Error: ${e.message}",
                Toast.LENGTH_LONG
            ).show()
        }
    }

    // CSV EXPORT HELPERS

    private fun q(s: String): String {
        return "\"" + s.replace("\"", "\"\"") + "\""
    }

    private fun buildCsv(): String {
        val sb = StringBuilder()

        // UTF-8 BOM for Excel compatibility
        sb.append('\uFEFF')

        // Independent columns for English and Persian text
        sb.append(
            listOf(
                "time",
                "run_host",
                "run_port",
                "resolved_ip",
                "test",
                "protocol",
                "destination_ip",
                "destination_host",
                "destination_port",
                "verdict",
                "metric_type",
                "metric_value_pct",
                "samples",
                "successes",
                "no_response_or_failures",
                "p95_ms",
                "min_ms",
                "avg_ms",
                "max_ms",
                "jitter_ms",
                "payload_hex",
                "outcome_breakdown",
                "detail_en",
                "detail_fa"
            ).joinToString(",") { q(it) }
        ).append("\r\n")

        val tcpAttempts = Regex(
            "TCP connect attempts: (\\d+)/(\\d+) successful; (\\d+) failed \\(([0-9.]+)%\\)"
        )

        val udpReplies = Regex(
            "replies (\\d+)/(\\d+); no response (\\d+)/(\\d+) \\(([0-9.]+)%\\)"
        )

        val p95Pattern = Regex(
            "P95 (?:connect|response) time: ([0-9.]+) ms"
        )

        val breakdownPattern = Regex(
            "\\)\\. ([^.]*)\\. P95"
        )

        for (run in runs.reversed()) {
            for (r in run.rows) {

                var samples = ""
                var successes = ""
                var failures = ""

                var metricValue =
                    if (r.hasStats) fmt(r.loss) else ""

                val tcp = tcpAttempts.find(r.detail)
                val udp = udpReplies.find(r.detail)

                if (tcp != null) {
                    successes = tcp.groupValues[1]
                    samples = tcp.groupValues[2]
                    failures = tcp.groupValues[3]
                    metricValue = tcp.groupValues[4]

                } else if (udp != null) {
                    successes = udp.groupValues[1]
                    samples = udp.groupValues[2]
                    failures = udp.groupValues[3]
                    metricValue = udp.groupValues[5]
                }

                val p95 =
                    p95Pattern.find(r.detail)
                        ?.groupValues
                        ?.getOrNull(1) ?: ""

                val breakdown =
                    breakdownPattern.find(r.detail)
                        ?.groupValues
                        ?.getOrNull(1) ?: ""

                val protocol = r.proto.ifBlank {
                    when {
                        r.test.contains("UDP", true) -> "UDP"
                        r.test.contains("TCP", true) -> "TCP"
                        r.test.contains("TLS", true) -> "TLS"
                        r.test.contains("SNI", true) -> "TLS"
                        else -> ""
                    }
                }

                val detailFa =
                    if (r.detailFa.isNotEmpty()) {
                        r.detailFa
                    } else {
                        Fa.verdict(r.verdict)
                    }

                val columns = listOf(
                    run.time,
                    run.host,
                    run.port.toString(),
                    run.ip,
                    r.test,
                    protocol,
                    r.tgtIp,
                    r.tgtHost,
                    if (r.tgtPort > 0) r.tgtPort.toString() else "",
                    r.verdict,
                    r.lossLabel,
                    metricValue,
                    samples,
                    successes,
                    failures,
                    p95,
                    if (r.hasStats) fmt(r.min) else "",
                    if (r.hasStats) fmt(r.avg) else "",
                    if (r.hasStats) fmt(r.max) else "",
                    if (r.hasStats) fmt(r.jitter) else "",
                    r.payloadHex,
                    breakdown,
                    r.detail,
                    detailFa
                )

                sb.append(
                    columns.joinToString(",") { q(it) }
                ).append("\r\n")
            }
        }

        return sb.toString()
    }
}
