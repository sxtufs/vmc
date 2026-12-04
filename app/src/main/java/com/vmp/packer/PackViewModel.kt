package com.vmp.packer

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Process-scoped pack state: the selected APK, the mapping, the keystore
 * password, the log and the running scan/pack. Owning it at process level
 * rather than activity level means configuration changes never cancel work,
 * and [PackService] can keep the process alive while a pack runs in the
 * background.
 */
object PackViewModel {

    enum class Op { IDLE, SCANNING, PACKING }

    data class Input(val uri: Uri, val displayName: String?, val sizeBytes: Long)

    sealed interface MappingState {
        data object None : MappingState
        data class Loading(val uri: Uri, val name: String) : MappingState
        data class Ready(val uri: Uri, val name: String, val mapping: ProguardMapping) : MappingState
        data class Failed(val uri: Uri, val name: String, val message: String?) : MappingState
    }

    data class ScanOutcome(
        val result: Packer.ScanResult,
        val saved: Set<String>,
        val mapping: ProguardMapping?
    )

    sealed interface StartResult {
        data object Started : StartResult
        data object Refused : StartResult
        data class NeedsPassword(val profile: JksProfileStore.Profile) : StartResult
    }

    /** Everything a pack needs, captured so a failed run can be retried as-is. */
    class PackRequest(
        val uri: Uri,
        val displayName: String?,
        val debugMode: Boolean,
        val identityTag: String?,
        val mapping: ProguardMapping?,
        val profile: JksProfileStore.Profile?
    )

    const val MAX_MAPPING_BYTES = 64L * 1024L * 1024L
    private const val MAX_FILE_LOG_BYTES = 2L * 1024L * 1024L
    private const val LOG_FILE = "vmc.log"

    private lateinit var appContext: Context

    fun init(context: Context) {
        if (!::appContext.isInitialized) {
            appContext = context.applicationContext
            refreshHistory()
        }
    }

    val historyStore: PackHistory by lazy {
        PackHistory(appContext.getSharedPreferences(PackHistory.FILE, Context.MODE_PRIVATE))
    }

    private val _history = MutableStateFlow<List<PackHistory.Entry>>(emptyList())
    val history: StateFlow<List<PackHistory.Entry>> = _history.asStateFlow()

    // ---- recent outputs --------------------------------------------------

    /** Reloads the list and drops entries whose cache file is gone. */
    fun refreshHistory() {
        val stored = try {
            historyStore.entries()
        } catch (_: Exception) {
            emptyList()
        }
        _history.value = stored.filter { File(it.path).exists() }
    }

    fun clearHistory() {
        historyStore.clear()
        _history.value = emptyList()
    }

    val settings: PackSettings by lazy {
        PackSettings(appContext.getSharedPreferences(PackSettings.FILE, Context.MODE_PRIVATE))
    }
    val exclusions: ExclusionStore by lazy {
        ExclusionStore(appContext.getSharedPreferences(ExclusionStore.FILE, Context.MODE_PRIVATE))
    }

    private val scope = CoroutineScope(Job() + Dispatchers.Main.immediate)

    private val _op = MutableStateFlow(Op.IDLE)
    val op: StateFlow<Op> = _op.asStateFlow()

    private val _input = MutableStateFlow<Input?>(null)
    val input: StateFlow<Input?> = _input.asStateFlow()

    private val _mapping = MutableStateFlow<MappingState>(MappingState.None)
    val mapping: StateFlow<MappingState> = _mapping.asStateFlow()

    private val _scan = MutableStateFlow<ScanOutcome?>(null)
    val scan: StateFlow<ScanOutcome?> = _scan.asStateFlow()

    private val _finished = MutableStateFlow<File?>(null)
    val finished: StateFlow<File?> = _finished.asStateFlow()

    /** Message of the last failed pack, or null; drives the Retry affordance. */
    private val _failure = MutableStateFlow<String?>(null)
    val failure: StateFlow<String?> = _failure.asStateFlow()

    private val _log = MutableStateFlow("")
    val log: StateFlow<String> = _log.asStateFlow()

    private val logBuffer = PackLog()
    private val logLock = Any()
    private val fileLogExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    @Volatile private var fileLogTruncated = false

    private var work: Job? = null
    private var inputJob: Job? = null
    private var lastRequest: PackRequest? = null

    private var password: CharArray? = null
    private var classMemoKey = ""
    private var classMemo: Map<String, List<Pair<String, Int>>> = emptyMap()

    private fun ctx(): Context = appContext

    // ---- input selection -------------------------------------------------

    fun selectInput(uri: Uri) {
        work?.cancel()
        work = null
        _op.value = Op.IDLE
        _failure.value = null
        inputJob?.cancel()
        clearMapping()
        resetClassMemo()
        settings.lastScanPackage = null
        resetLog()
        _input.value = Input(uri, null, -1)
        inputJob = scope.launch {
            val (name, size) = queryMeta(uri)
            if (_input.value?.uri != uri) return@launch
            _input.value = Input(uri, name, size)
            log("Selected APK: ${name ?: uri}")
            resolveManifestPackage(uri)
        }
    }

    private suspend fun queryMeta(uri: Uri): Pair<String?, Long> {
        var name: String? = null
        var size = -1L
        try {
            withContext(Dispatchers.IO) {
                ctx().contentResolver.query(
                    uri,
                    arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                    null, null, null
                )?.use { c ->
                    if (c.moveToFirst()) {
                        val ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        val si = c.getColumnIndex(OpenableColumns.SIZE)
                        if (ni >= 0) name = c.getString(ni)
                        if (si >= 0 && !c.isNull(si)) size = c.getLong(si)
                    }
                }
            }
        } catch (_: Exception) {
        }
        return name to size
    }

    private suspend fun resolveManifestPackage(uri: Uri) {
        try {
            val pkg = withContext(Dispatchers.Default) {
                var bytes: ByteArray? = null
                ctx().contentResolver.openInputStream(uri)?.use { ins ->
                    java.util.zip.ZipInputStream(ins.buffered()).use { zis ->
                        var e = zis.nextEntry
                        while (e != null && bytes == null) {
                            if (e.name == "AndroidManifest.xml")
                                bytes = ApkUtil.readLimited(zis, MAX_ZIP_ENTRY_BYTES)
                            e = zis.nextEntry
                        }
                    }
                }
                bytes?.let { AxmlPatcher.readTargets(it).manifestPackage }
            }
            if (_input.value?.uri != uri) return
            settings.lastScanPackage = pkg
            val n = exclusions.savedFor(pkg, null, null).size
            if (n > 0) log("Saved exclusions for $pkg: $n package(s)")
        } catch (c: CancellationException) {
            throw c
        } catch (t: Exception) {
            if (_input.value?.uri == uri) {
                log("(manifest package resolve failed: ${t.message})")
            }
        }
    }

    fun clearInput() {
        work?.cancel()
        work = null
        _op.value = Op.IDLE
        inputJob?.cancel()
        _input.value = null
        settings.lastScanPackage = null
    }

    // ---- mapping ---------------------------------------------------------

    fun mappingDisplayName(uri: Uri): String =
        uri.lastPathSegment
            ?.substringAfterLast('/')
            ?.substringAfterLast(':')
            ?.takeIf { it.isNotBlank() }
            ?: "mapping.txt"

    fun loadMapping(uri: Uri) {
        val name = mappingDisplayName(uri)
        _mapping.value = MappingState.Loading(uri, name)
        resetClassMemo()
        scope.launch {
            try {
                val parsed = withContext(Dispatchers.IO) {
                    val bytes = ctx().contentResolver.openInputStream(uri)?.use {
                        ApkUtil.readLimited(it, MAX_MAPPING_BYTES)
                    } ?: error("Cannot open mapping file")
                    ProguardMapping.parseUtf8(bytes)
                }
                if ((_mapping.value as? MappingState.Loading)?.uri != uri) return@launch
                _mapping.value = MappingState.Ready(uri, name, parsed)
                log("Mapping loaded · ${formattedCount(parsed.classCount)} classes")
                if (settings.debugMode) {
                    log("Mapping fingerprint: ${parsed.fingerprint.take(12)}")
                }
                parsed.warnings.forEach { log("Mapping warning: $it") }
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                if ((_mapping.value as? MappingState.Loading)?.uri == uri) {
                    _mapping.value = MappingState.Failed(uri, name, t.message)
                    log("ERROR: ${t.message}")
                }
            }
        }
    }

    fun clearMapping() {
        _mapping.value = MappingState.None
        resetClassMemo()
    }

    private fun readyMapping(): ProguardMapping? = (_mapping.value as? MappingState.Ready)?.mapping

    // ---- scan ------------------------------------------------------------

    fun scan(): Boolean {
        val selected = _input.value ?: return false
        if (_op.value != Op.IDLE) return false
        val state = _mapping.value
        if (state !is MappingState.None && readyMapping() == null) {
            log("Mapping is still loading or invalid; clear it or select a valid mapping.txt")
            return false
        }
        val runMapping = readyMapping()
        _op.value = Op.SCANNING
        PackService.start(ctx())
        work = scope.launch {
            try {
                // The manifest resolver owns lastScanPkg; wait for it before
                // loading persisted exclusions for this APK.
                inputJob?.join()
                if (_input.value?.uri != selected.uri) return@launch
                val runScanExcludes = exclusions.scanExcludesFor(
                    settings.lastScanPackage, runMapping?.fingerprint
                )
                val res = withContext(Dispatchers.Default) {
                    Packer.scanPackages(
                        ctx(), selected.uri,
                        excludeLines = runScanExcludes,
                        mapping = runMapping,
                        onEvent = ::renderEvent,
                        onLog = ::log
                    )
                }
                if (_input.value?.uri != selected.uri) return@launch
                val saved = exclusions.savedFor(
                    res.manifestPackage, runMapping?.fingerprint, availableExclusionPaths(res)
                )
                _scan.value = ScanOutcome(res, saved, runMapping)
            } catch (c: CancellationException) {
                log("SCAN CANCELLED")
                throw c
            } catch (t: Exception) {
                log("SCAN ERROR: ${t.message}")
            } finally {
                work = null
                _op.value = Op.IDLE
            }
        }
        return true
    }

    fun scanOutcomeConsumed() {
        _scan.value = null
    }

    // ---- pack ------------------------------------------------------------

    fun startPack(): StartResult {
        val selected = _input.value ?: return StartResult.Refused
        if (_op.value != Op.IDLE) return StartResult.Refused
        val profile = JksProfileStore.load(ctx())
        if (profile != null && password == null) return StartResult.NeedsPassword(profile)
        if (_mapping.value !is MappingState.None && readyMapping() == null) {
            log("Mapping is still loading or invalid; clear it or select a valid mapping.txt")
            return StartResult.Refused
        }
        val request = PackRequest(
            uri = selected.uri,
            displayName = selected.displayName,
            debugMode = settings.debugMode,
            identityTag = settings.identityTag.takeIf { it.isNotBlank() },
            mapping = readyMapping(),
            profile = profile
        )
        lastRequest = request
        return runPack(request)
    }

    /** Re-runs the previous pack, provided its inputs are still the ones on screen. */
    fun retry(): Boolean {
        val request = lastRequest ?: return false
        if (_op.value != Op.IDLE) return false
        val verdict = RetryPolicy.check(
            requestInput = request.uri.toString(),
            requestMapping = request.mapping?.fingerprint,
            currentInput = _input.value?.uri?.toString(),
            currentMapping = readyMapping()?.fingerprint,
            needsPassword = request.profile != null,
            hasPassword = password != null
        )
        when (verdict) {
            RetryPolicy.Verdict.InputChanged -> {
                log("The input APK changed since that pack; press PACK to start again")
                _failure.value = null
                return false
            }
            RetryPolicy.Verdict.MappingChanged -> {
                log("The mapping changed since that pack; press PACK to start again")
                _failure.value = null
                return false
            }
            RetryPolicy.Verdict.PasswordMissing -> {
                log("The keystore password is no longer held; press PACK to enter it again")
                _failure.value = null
                return false
            }
            RetryPolicy.Verdict.Allowed -> Unit
        }
        log("Retrying pack")
        return runPack(request) == StartResult.Started
    }

    private fun runPack(request: PackRequest): StartResult {
        val runProfile = request.profile
        val runPassword = password?.copyOf()
        _failure.value = null
        _op.value = Op.PACKING
        PackService.start(ctx())
        work = scope.launch {
            try {
                inputJob?.join()
                val runPackage = settings.lastScanPackage
                val runExcludes = exclusions.savedFor(runPackage, request.mapping?.fingerprint, null)
                val output = withContext(Dispatchers.Default) {
                    val signingSource = if (runProfile != null) {
                        SigningSource.ImportedJks(
                            runProfile.file,
                            runProfile.alias,
                            runPassword ?: error("Custom JKS password is not available")
                        )
                    } else null
                    try {
                        Packer.pack(
                            ctx(), request.uri,
                            debugMode = request.debugMode,
                            identityTag = request.identityTag,
                            signingSource = signingSource,
                            mapping = request.mapping,
                            excludeLines = runExcludes.toList(),
                            onEvent = ::renderEvent,
                            onLog = ::log
                        )
                    } finally {
                        (signingSource as? SigningSource.ImportedJks)?.clearPassword()
                    }
                }
                log("Done! Output: ${output.absolutePath}")
                try {
                    historyStore.record(
                        PackHistory.Entry(
                            name = output.name,
                            path = output.absolutePath,
                            inputName = request.displayName
                                ?: request.uri.lastPathSegment ?: "",
                            timestamp = System.currentTimeMillis(),
                            sizeBytes = output.length()
                        )
                    )
                } catch (_: Exception) {
                }
                refreshHistory()
                _finished.value = output
            } catch (c: CancellationException) {
                Packer.cleanupCancelledPack(ctx())
                log("PACK CANCELLED")
                throw c
            } catch (t: Exception) {
                log("ERROR: ${t.message}")
                _failure.value = t.message ?: "Pack failed"
            } finally {
                runPassword?.fill('\u0000')
                work = null
                _op.value = Op.IDLE
            }
        }
        return StartResult.Started
    }

    fun outputConsumed() {
        _finished.value = null
    }

    fun cancelWork() {
        work?.cancel()
    }

    // ---- keystore password ----------------------------------------------

    fun setPassword(value: CharArray?) {
        password?.fill('\u0000')
        password = value
    }

    /** Seeds the password after a recreation without overwriting a live one. */
    fun adoptPasswordIfAbsent(value: CharArray?) {
        if (password == null) password = value
    }

    fun clearPassword() {
        password?.fill('\u0000')
        password = null
    }

    // ---- class-count preview --------------------------------------------

    fun loadClassCounts(
        packagePath: String,
        mappingForScan: ProguardMapping?,
        onLoaded: (Map<String, List<Pair<String, Int>>>) -> Unit,
        onFailed: (Throwable) -> Unit
    ) {
        val selected = _input.value?.uri
        if (selected == null) {
            onFailed(IllegalStateException("No APK is selected"))
            return
        }
        if (_mapping.value !is MappingState.None && mappingForScan == null) {
            onFailed(IllegalStateException("The selected mapping is not ready"))
            return
        }
        scope.launch {
            try {
                val fresh = Packer.scanPackages(
                    ctx(), selected,
                    forceFresh = true,
                    packageFilter = packagePath,
                    excludeLines = exclusions.scanExcludesFor(
                        settings.lastScanPackage, mappingForScan?.fingerprint
                    ),
                    mapping = mappingForScan
                ) { message -> log(message) }
                if (_input.value?.uri == selected &&
                    readyMapping()?.fingerprint == mappingForScan?.fingerprint
                ) {
                    onLoaded(fresh.classCounts)
                }
            } catch (error: Exception) {
                onFailed(error)
            }
        }
    }

    fun memoFor(key: String): Map<String, List<Pair<String, Int>>>? =
        if (classMemoKey == key) classMemo else null

    fun putMemo(key: String, counts: Map<String, List<Pair<String, Int>>>) {
        classMemo = counts
        classMemoKey = key
    }

    private fun resetClassMemo() {
        classMemo = emptyMap()
        classMemoKey = ""
    }

    // ---- log -------------------------------------------------------------

    fun log(message: String) {
        val line = message + "\n"
        synchronized(logLock) {
            logBuffer.append(line)
            _log.value = logBuffer.text
        }
        try {
            fileLogExecutor.execute { appendFileLog(line) }
        } catch (_: Exception) {
        }
    }

    fun resetLog() {
        synchronized(logLock) {
            logBuffer.clear()
            _log.value = ""
            fileLogTruncated = false
        }
        try {
            fileLogExecutor.execute {
                try {
                    val dir = ctx().getExternalFilesDir(null) ?: ctx().cacheDir
                    File(dir, LOG_FILE).writeText("")
                } catch (_: Exception) {
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun appendFileLog(line: String) {
        if (fileLogTruncated) return
        try {
            val dir = ctx().getExternalFilesDir(null) ?: ctx().cacheDir
            val logFile = File(dir, LOG_FILE)
            val bytes = line.toByteArray(Charsets.UTF_8)
            if (logFile.length() + bytes.size <= MAX_FILE_LOG_BYTES) {
                FileOutputStream(logFile, true).use { it.write(bytes) }
            } else {
                val marker = "[Log file truncated at $MAX_FILE_LOG_BYTES bytes]\n"
                    .toByteArray(Charsets.UTF_8)
                if (logFile.length() + marker.size <= MAX_FILE_LOG_BYTES) {
                    FileOutputStream(logFile, true).use { it.write(marker) }
                }
                fileLogTruncated = true
            }
        } catch (_: Exception) {
        }
    }

    private fun renderEvent(event: PackEvent) {
        if (event.phase == PackPhase.COMPLETE) return
        val progress = event.progress?.let { " ${it.times(100).toInt()}%" } ?: ""
        val phase = event.phase.name.replace('_', ' ')
            .lowercase()
            .replaceFirstChar { it.titlecase() }
        log("$phase$progress · ${event.message}")
    }

    private fun availableExclusionPaths(res: Packer.ScanResult): Set<String> {
        val paths = HashSet<String>(res.pkgPaths)
        res.classCounts.values.forEach { classes ->
            classes.forEach { (path, _) -> paths.add(path) }
        }
        return paths
    }

    private fun formattedCount(n: Int): String =
        java.text.DecimalFormat("#,###").format(n.toLong())
}
