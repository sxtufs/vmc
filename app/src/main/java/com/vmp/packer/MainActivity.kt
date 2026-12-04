package com.vmp.packer

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SwitchCompat
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.launch
import java.io.File
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private val vm: PackViewModel get() = PackViewModel

    private val notificationPermission = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (!granted) log("Notifications are off; packing still continues while the app is open")
    }

    private lateinit var inputCard: View
    private lateinit var inputName: TextView
    private lateinit var inputMeta: TextView
    private lateinit var mappingCard: View
    private lateinit var mappingName: TextView
    private lateinit var mappingMeta: TextView
    private lateinit var mappingClearBtn: TextView
    private lateinit var packBtn: View
    private lateinit var scanBtn: View
    private lateinit var debugSwitch: SwitchCompat
    private lateinit var identityEdit: android.widget.EditText
    private lateinit var identityRow: View
    private lateinit var jksStatus: TextView
    private lateinit var importJksBtn: TextView
    private lateinit var removeJksBtn: TextView
    private lateinit var logView: TextView
    private lateinit var logScroll: android.widget.ScrollView
    private lateinit var historyCard: View
    private lateinit var historyList: android.widget.LinearLayout
    private lateinit var historyClearBtn: TextView
    private lateinit var optionsView: View
    private var renderedLogLength = 0

    private val pickLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            vm.selectInput(uri)
        } else {
            log("No APK selected")
        }
    }

    private val jksPickLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            showJksImportDialog(uri)
        } else {
            log("No JKS selected")
        }
    }

    private val mappingPickLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            vm.loadMapping(uri)
        } else {
            log("No mapping file selected")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        PackViewModel.init(applicationContext)
        requestNotificationPermissionIfNeeded()
        WindowCompat.enableEdgeToEdge(window)
        setContentView(R.layout.activity_main)
        applySystemBarInsets()

        findViewById<android.widget.ImageButton>(R.id.gearBtn)
            .setOnClickListener { showSettingsDialog() }

        inputCard = findViewById(R.id.inputCard)
        inputName = findViewById(R.id.inputName)
        inputMeta = findViewById(R.id.inputMeta)
        mappingCard = findViewById(R.id.mappingCard)
        mappingName = findViewById(R.id.mappingName)
        mappingMeta = findViewById(R.id.mappingMeta)
        mappingClearBtn = findViewById(R.id.mappingClearBtn)
        mappingCard.setOnClickListener { openMappingPicker() }
        mappingClearBtn.setOnClickListener {
            vm.clearMapping()
            log("Mapping file cleared")
        }
        packBtn = findViewById(R.id.packBtn)
        scanBtn = findViewById(R.id.scanBtn)
        packBtn.isEnabled = false
        scanBtn.isEnabled = false
        logView = findViewById(R.id.log)
        logScroll = findViewById(R.id.logScroll)
        historyCard = findViewById(R.id.historyCard)
        historyList = findViewById(R.id.historyList)
        historyClearBtn = findViewById(R.id.historyClearBtn)
        historyClearBtn.setOnClickListener { vm.clearHistory() }

        optionsView = layoutInflater.inflate(R.layout.dialog_options, null)
        debugSwitch = optionsView.findViewById(R.id.debugSwitch)
        debugSwitch.isChecked = vm.settings.debugMode
        identityEdit = optionsView.findViewById(R.id.identityEdit)
        identityEdit.setText(vm.settings.identityTag)
        identityRow = optionsView.findViewById(R.id.identityRow)
        jksStatus = optionsView.findViewById(R.id.jksStatus)
        importJksBtn = optionsView.findViewById(R.id.importJksBtn)
        removeJksBtn = optionsView.findViewById(R.id.removeJksBtn)
        applyIdentityEnabled()
        refreshJksUi()
        importJksBtn.setOnClickListener {
            jksPickLauncher.launch(arrayOf("application/octet-stream", "*/*"))
        }
        removeJksBtn.setOnClickListener {
            vm.clearPassword()
            JksProfileStore.remove(this)
            refreshJksUi()
            log("Custom JKS removed; generated signing identity restored")
        }

        inputCard.setOnClickListener { openPicker() }
        findViewById<TextView>(R.id.copyLogBtn).setOnClickListener { copyLogToClipboard() }
        findViewById<TextView>(R.id.retryBtn).setOnClickListener { vm.retry() }
        scanBtn.setOnClickListener { vm.scan() }

        packBtn.setOnClickListener {
            if (vm.op.value == PackViewModel.Op.PACKING) {
                vm.cancelWork()
                return@setOnClickListener
            }
            if (vm.input.value == null) {
                log("Pick an input APK first!")
                return@setOnClickListener
            }
            vm.settings.debugMode = debugSwitch.isChecked
            vm.settings.identityTag = identityEdit.text.toString()
            startPack()
        }

        observeState()
        renderMapping(vm.mapping.value)
        vm.input.value?.let { renderInput(it) }
        renderControls()
    }

    /**
     * Android 13+ needs runtime consent before the foreground service can show
     * its progress notification. Refusal is harmless: the service still runs.
     */
    private fun requestNotificationPermissionIfNeeded() {
        if (android.os.Build.VERSION.SDK_INT < 33) return
        val granted = ContextCompat.checkSelfPermission(
            this, android.Manifest.permission.POST_NOTIFICATIONS
        ) == android.content.pm.PackageManager.PERMISSION_GRANTED
        if (!granted) {
            notificationPermission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    /**
     * The view model outlives configuration changes, so everything it owns is
     * re-rendered from state instead of being rebuilt here.
     */
    private fun observeState() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { vm.log.collect { renderLog(it) } }
                launch { vm.op.collect { renderOp(it) } }
                launch { vm.input.collect { renderInput(it) } }
                launch { vm.mapping.collect { renderMapping(it) } }
                launch { vm.history.collect { renderHistory(it) } }
                launch { vm.failure.collect { renderFailure(it) } }
                launch {
                    vm.scan.collect { outcome ->
                        if (outcome != null) {
                            vm.scanOutcomeConsumed()
                            showExcludeDialog(outcome.result, outcome.saved, outcome.mapping)
                        }
                    }
                }
                launch {
                    vm.finished.collect { file ->
                        if (file != null) {
                            vm.outputConsumed()
                            showOutputActions(file)
                        }
                    }
                }
            }
        }
    }

    private fun renderInput(input: PackViewModel.Input?) {
        if (input != null) {
            inputName.text = input.displayName ?: input.uri.lastPathSegment ?: "Selected APK"
            inputMeta.text = if (input.sizeBytes >= 0)
                String.format(Locale.US, "%.1f MB · Tap to change", input.sizeBytes / 1048576.0)
            else "Tap to change"
        }
        renderControls()
    }

    private fun renderOp(op: PackViewModel.Op) {
        setPackRunning(op == PackViewModel.Op.PACKING)
        renderControls(op)
        renderFailure(vm.failure.value)
    }

    private fun renderControls(op: PackViewModel.Op = vm.op.value) {
        val idle = op == PackViewModel.Op.IDLE
        val hasInput = vm.input.value != null
        scanBtn.isEnabled = hasInput && idle
        packBtn.isEnabled = when (op) {
            PackViewModel.Op.PACKING -> true
            PackViewModel.Op.SCANNING -> false
            PackViewModel.Op.IDLE -> hasInput
        }
        inputCard.isEnabled = idle
        applyBtnAlpha()
    }

    private fun renderMapping(state: PackViewModel.MappingState) {
        when (state) {
            is PackViewModel.MappingState.None -> {
                mappingName.text = "R8 / ProGuard · Optional"
                mappingMeta.text = "Select mapping.txt to restore original class names"
                mappingClearBtn.visibility = View.GONE
            }
            is PackViewModel.MappingState.Loading -> {
                mappingName.text = state.name
                mappingMeta.text = "Loading mapping.txt…"
                mappingClearBtn.visibility = View.VISIBLE
            }
            is PackViewModel.MappingState.Ready -> {
                val warningText = if (state.mapping.warnings.isEmpty()) "" else
                    " · ${state.mapping.warnings.size} warning(s)"
                mappingName.text = state.name
                mappingMeta.text = "${formattedCount(state.mapping.classCount)} classes mapped" +
                        "$warningText · Tap to replace"
                mappingClearBtn.visibility = View.VISIBLE
            }
            is PackViewModel.MappingState.Failed -> {
                mappingName.text = state.name
                mappingMeta.text = "Couldn’t load mapping.txt · Tap to replace"
                mappingClearBtn.visibility = View.VISIBLE
            }
        }
    }

    private fun renderLog(text: String) {
        val empty = findViewById<View>(R.id.logEmpty)
        if (text.isEmpty()) {
            logView.text = ""
            renderedLogLength = 0
            empty.visibility = View.VISIBLE
            return
        }
        empty.visibility = View.GONE
        if (text.length > renderedLogLength) {
            logView.append(text.substring(renderedLogLength))
        } else if (text.length < renderedLogLength) {
            logView.text = text
        }
        renderedLogLength = text.length
        logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
    }

    /** The identity row is always live: signing is no longer a toggle. */
    private fun applyIdentityEnabled() {
        identityRow.alpha = 1f
        identityEdit.isEnabled = true
    }

    private fun refreshJksUi() {
        val profile = JksProfileStore.load(this)
        if (profile != null) {
            vm.adoptPasswordIfAbsent(JksProfileStore.loadPassword(this))
        }
        val customActive = profile != null
        identityEdit.isEnabled = !customActive
        identityEdit.isFocusable = !customActive
        identityEdit.isFocusableInTouchMode = !customActive
        identityEdit.isClickable = !customActive
        identityEdit.isLongClickable = !customActive
        identityEdit.isCursorVisible = !customActive
        identityEdit.hint = if (customActive)
            "Custom JKS selected"
        else "Blank uses the app package"
        identityRow.alpha = if (customActive) 0.5f else 1f

        if (profile == null) {
            jksStatus.text = "No custom JKS imported"
            removeJksBtn.visibility = View.GONE
            importJksBtn.text = "Import JKS"
            return
        }
        jksStatus.text = "${profile.name} · alias ${profile.alias}\n" +
                "SHA-256: ${profile.certSha256}"
        removeJksBtn.visibility = View.VISIBLE
        importJksBtn.text = "Import JKS"
    }

    private fun showJksImportDialog(uri: Uri) {
        val view = layoutInflater.inflate(R.layout.dialog_jks_import, null)
        val nameEdit = view.findViewById<EditText>(R.id.jksNameEdit)
        val aliasEdit = view.findViewById<EditText>(R.id.jksAliasEdit)
        val passwordEdit = view.findViewById<EditText>(R.id.jksPasswordEdit)
        val dialog = AlertDialog.Builder(this)
            .setView(view)
            .create()
        val cancelButton = view.findViewById<TextView>(R.id.jksCancelBtn)
        val importButton = view.findViewById<TextView>(R.id.jksImportBtn)
        dialog.setOnShowListener {
            fun updateImportEnabled() {
                val enabled = nameEdit.text.toString().trim().isNotEmpty() &&
                        aliasEdit.text.toString().trim().isNotEmpty() &&
                        passwordEdit.text.toString().isNotEmpty()
                importButton.isEnabled = enabled
                importButton.alpha = if (enabled) 1f else 0.45f
            }
            val formWatcher = object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                    updateImportEnabled()
                }
                override fun afterTextChanged(s: Editable?) = Unit
            }
            nameEdit.addTextChangedListener(formWatcher)
            aliasEdit.addTextChangedListener(formWatcher)
            passwordEdit.addTextChangedListener(formWatcher)
            cancelButton.setOnClickListener { dialog.dismiss() }
            importButton.setOnClickListener {
                val password = passwordEdit.text.toString().toCharArray()
                try {
                    val profile = JksProfileStore.importJks(
                        this, uri, nameEdit.text.toString(), aliasEdit.text.toString(), password
                    )
                    vm.setPassword(password.copyOf())
                    refreshJksUi()
                    log("Imported custom JKS '${profile.name}' with alias '${profile.alias}'")
                    dialog.dismiss()
                } catch (t: Throwable) {
                    passwordEdit.error = t.message ?: "Invalid JKS or password"
                } finally {
                    password.fill('\u0000')
                }
            }
            updateImportEnabled()
        }
        dialog.show()
        styleJksDialog(dialog)
    }

    private fun askForJksPassword(profile: JksProfileStore.Profile) {
        val passwordEdit = EditText(this).apply {
            hint = "Password"
            background = getDrawable(R.drawable.bg_search_box)
            gravity = android.view.Gravity.CENTER_VERTICAL
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                    android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
            minHeight = (48f * resources.displayMetrics.density).toInt()
            val horizontal = (16f * resources.displayMetrics.density).toInt()
            setPadding(horizontal, 0, horizontal, 0)
            textSize = 16f
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("Keystore")
            .setView(passwordEdit)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Use", null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val password = passwordEdit.text.toString().toCharArray()
                try {
                    JksProfileStore.validatePassword(profile, password)
                    JksProfileStore.rememberPassword(this, password)
                    vm.setPassword(password.copyOf())
                    dialog.dismiss()
                    startPack()
                } catch (t: Throwable) {
                    passwordEdit.error = t.message ?: "Invalid JKS password"
                } finally {
                    password.fill('\u0000')
                }
            }
        }
        dialog.show()
        styleJksDialog(dialog)
    }

    private fun showSettingsDialog() {
        (optionsView.parent as? ViewGroup)?.removeView(optionsView)
        val d = AlertDialog.Builder(this).setView(optionsView).create()
        optionsView.findViewById<TextView>(R.id.btnClose).setOnClickListener { d.dismiss() }
        d.show()
        styleDialog(d)
    }

    private fun styleDialog(dialog: AlertDialog) {
        val window = dialog.window ?: return
        val margin = (24f * resources.displayMetrics.density).toInt()
        window.setBackgroundDrawableResource(R.drawable.bg_dialog)
        window.setLayout(
            resources.displayMetrics.widthPixels - margin * 2,
            android.view.WindowManager.LayoutParams.WRAP_CONTENT
        )
    }
    private fun styleJksDialog(dialog: AlertDialog) {
        styleDialog(dialog)
        dialog.window?.setLayout(
            (resources.displayMetrics.widthPixels * 0.80f).toInt(),
            android.view.WindowManager.LayoutParams.WRAP_CONTENT
        )
    }


    /**
     * Keep the toolbar's background edge-to-edge while moving its controls below
     * the status bar. The rest of the screen only receives bottom/side insets so
     * the first card does not gain an unnecessary top gap.
     */
    private fun applySystemBarInsets() {
        val root = findViewById<View>(R.id.mainRoot)
        val toolbar = findViewById<View>(R.id.toolbar)
        val insetHost = window.decorView.findViewById<View>(android.R.id.content)
        val baseRootLeft = root.paddingLeft
        val baseRootTop = root.paddingTop
        val baseRootRight = root.paddingRight
        val baseRootBottom = root.paddingBottom
        val baseToolbarHeight = toolbar.layoutParams.height
        val baseToolbarLeft = toolbar.paddingLeft
        val baseToolbarTop = toolbar.paddingTop
        val baseToolbarRight = toolbar.paddingRight
        val baseToolbarBottom = toolbar.paddingBottom

        ViewCompat.setOnApplyWindowInsetsListener(insetHost) { _, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                        WindowInsetsCompat.Type.displayCutout()
            )
            val toolbarParams = toolbar.layoutParams
            val toolbarHeight = baseToolbarHeight + bars.top
            if (toolbarParams.height != toolbarHeight) {
                toolbarParams.height = toolbarHeight
                toolbar.layoutParams = toolbarParams
            }
            toolbar.setPadding(
                baseToolbarLeft,
                baseToolbarTop + bars.top,
                baseToolbarRight,
                baseToolbarBottom
            )
            root.setPadding(
                baseRootLeft + bars.left,
                baseRootTop,
                baseRootRight + bars.right,
                baseRootBottom + bars.bottom
            )
            insets
        }
        ViewCompat.requestApplyInsets(insetHost)
        insetHost.post { ViewCompat.requestApplyInsets(insetHost) }
    }

    private fun openMappingPicker() {
        mappingPickLauncher.launch(
            arrayOf("text/plain", "text/*", "application/octet-stream")
        )
    }

    private fun openPicker() {
        pickLauncher.launch(
            arrayOf(
                "application/vnd.android.package-archive",
                "application/octet-stream"
            )
        )
    }

    private fun excludeLineFor(pkgPath: String) = "!$pkgPath"

    /** Pill buttons are containers - alpha carries the disabled look. */
    private fun applyBtnAlpha() {
        scanBtn.alpha = if (scanBtn.isEnabled) 1f else 0.45f
        packBtn.alpha = if (packBtn.isEnabled) 1f else 0.45f
    }

    private fun formattedCount(n: Int): String =
        java.text.DecimalFormat("#,###").format(n.toLong())

    private fun showExcludeDialog(
        res: Packer.ScanResult,
        saved: Set<String>,
        mappingForScan: ProguardMapping?
    ) {
        val view = layoutInflater.inflate(R.layout.dialog_preview, null)
        val checked = BooleanArray(res.pkgPaths.size) {
            !saved.contains(excludeLineFor(res.pkgPaths[it]))
        }
        val pkgSet = res.pkgPaths.toSet()
        val extraExcludes = HashSet(saved.filter {
            !pkgSet.contains(it.removePrefix("!"))
        })
        val memoKey = "${vm.input.value?.uri}:${res.totalMethods}:" +
                "${mappingForScan?.fingerprint ?: "-"}"
        val cc: Map<String, List<Pair<String, Int>>> = when {
            res.classCounts.isNotEmpty() -> res.classCounts
            vm.memoFor(memoKey) != null -> vm.memoFor(memoKey)!!
            else -> emptyMap()
        }
        if (res.classCounts.isNotEmpty()) {
            vm.putMemo(memoKey, cc)
        }
        val adapter = PackagePreviewAdapter(
            layoutInflater = layoutInflater,
            density = resources.displayMetrics.density,
            paths = res.pkgPaths,
            counts = res.pkgCounts,
            checked = checked,
            classCounts = cc,
            memoKey = memoKey,
            extraExcludes = extraExcludes,
            formatCount = ::formattedCount,
            onLog = ::log,
            onLoadClassCounts = { packagePath, onLoaded, onFailed ->
                vm.loadClassCounts(packagePath, mappingForScan, onLoaded, onFailed)
            },
            onMemoUpdated = { updated ->
                vm.putMemo(memoKey, updated)
            }
        )

        val d = AlertDialog.Builder(this).setView(view).create()
        view.findViewById<TextView>(R.id.tvCount).text =
            getString(R.string.preview_methods, formattedCount(res.totalMethods))
        val lv = view.findViewById<MaxHeightListView>(R.id.lvPkgs)
        lv.maxHeightPx = (resources.displayMetrics.heightPixels * 0.55f).toInt()
        lv.adapter = adapter

        view.findViewById<EditText>(R.id.etSearch).addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(s: Editable?) { adapter.filter(s?.toString() ?: "") }
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        })
        view.findViewById<View>(R.id.btnSelectAll).setOnClickListener {
            adapter.setAll(true)
        }
        view.findViewById<View>(R.id.btnClearAll).setOnClickListener {
            adapter.setAll(false)
        }
        view.findViewById<TextView>(R.id.tvCancel).setOnClickListener { d.dismiss() }
        view.findViewById<TextView>(R.id.tvSave).setOnClickListener {
            val excludes = HashSet<String>()
            for (i in res.pkgPaths.indices)
                if (!checked[i]) excludes += excludeLineFor(res.pkgPaths[i])
            excludes += adapter.extraExcludes
            vm.exclusions.save(res.manifestPackage, excludes, mappingForScan?.fingerprint)
            val keep = checked.count { it }
            val clsN = excludes.count { !pkgSet.contains(it.removePrefix("!")) }
            log("Exclusions saved: ${excludes.size - clsN} package(s) + $clsN " +
                    "class/method(s) excluded, $keep package(s) kept")
            d.dismiss()
        }
        d.show()
        styleDialog(d)
    }

    private fun setPackRunning(running: Boolean) {
        packBtn.findViewById<TextView>(R.id.packLabel).text =
            if (running) "CANCEL" else "PACK"
        packBtn.contentDescription = if (running) "Cancel packing" else "Pack APK"
    }

    private fun startPack() {
        when (val result = vm.startPack()) {
            is PackViewModel.StartResult.NeedsPassword -> askForJksPassword(result.profile)
            else -> Unit
        }
    }

    private fun renderHistory(entries: List<PackHistory.Entry>) {
        historyCard.visibility = if (entries.isEmpty()) View.GONE else View.VISIBLE
        historyList.removeAllViews()
        if (entries.isEmpty()) return
        val now = System.currentTimeMillis()
        val density = resources.displayMetrics.density
        val vertical = (8f * density).toInt()
        for (entry in entries) {
            val row = android.widget.LinearLayout(this).apply {
                orientation = android.widget.LinearLayout.VERTICAL
                setPadding(0, vertical, 0, vertical)
                isClickable = true
                isFocusable = true
                background = getDrawable(R.drawable.bg_dashed_card)
            }
            val name = TextView(this).apply {
                text = entry.name
                textSize = 14f
                setTextColor(getColor(R.color.vmpTextPrimary))
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.MIDDLE
            }
            val meta = TextView(this).apply {
                text = listOf(
                    PackHistory.describeSize(entry.sizeBytes),
                    PackHistory.describeAge(entry.timestamp, now),
                    entry.inputName
                ).filter { it.isNotEmpty() }.joinToString(" · ")
                textSize = 12f
                setTextColor(getColor(R.color.vmpTextSecondary))
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
            }
            row.addView(name)
            row.addView(meta)
            row.setOnClickListener {
                val file = File(entry.path)
                if (!file.exists()) {
                    log("That output is no longer in the cache: ${entry.name}")
                    vm.refreshHistory()
                } else {
                    showOutputActions(file, title = "Pack output")
                }
            }
            historyList.addView(row)
        }
    }

    private fun renderFailure(message: String?) {
        findViewById<View>(R.id.retryBtn).visibility =
            if (message != null && vm.op.value == PackViewModel.Op.IDLE) View.VISIBLE else View.GONE
    }

    private fun copyLogToClipboard() {
        val text = logView.text?.toString() ?: return
        if (text.isBlank()) return
        try {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("vmp_log", text))
            android.widget.Toast.makeText(this, "Log copied", android.widget.Toast.LENGTH_SHORT).show()
        } catch (_: Throwable) {
            android.widget.Toast.makeText(this, "Log is too large to copy", android.widget.Toast.LENGTH_SHORT).show()
        }
    }

    private fun showOutputActions(file: File, title: String = "Pack complete") {
        if (isFinishing || isDestroyed) return
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(file.name)
            .setPositiveButton("Share") { _, _ -> shareOutput(file) }
            .setNeutralButton("Open") { _, _ -> openOutput(file) }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun contentUriFor(file: File): Uri =
        androidx.core.content.FileProvider.getUriForFile(this, "$packageName.fileprovider", file)

    private fun shareOutput(file: File) {
        try {
            val send = Intent(Intent.ACTION_SEND).apply {
                type = APK_MIME
                putExtra(Intent.EXTRA_STREAM, contentUriFor(file))
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(send, "Share APK"))
        } catch (t: Exception) {
            log("SHARE FAILED: ${t.message}")
        }
    }

    private fun openOutput(file: File) {
        try {
            val view = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(contentUriFor(file), APK_MIME)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(view)
        } catch (_: ActivityNotFoundException) {
            android.widget.Toast.makeText(this, "No app can open APKs", android.widget.Toast.LENGTH_SHORT).show()
        } catch (t: Exception) {
            log("OPEN FAILED: ${t.message}")
        }
    }

    private fun log(message: String) {
        vm.log(message)
    }

    companion object {
        private const val APK_MIME = "application/vnd.android.package-archive"
    }
}
