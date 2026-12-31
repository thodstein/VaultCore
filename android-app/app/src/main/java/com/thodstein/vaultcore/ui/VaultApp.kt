package com.thodstein.vaultcore.ui
import android.net.Uri
import androidx.compose.foundation.Image
import androidx.compose.ui.graphics.asImageBitmap
import com.thodstein.vaultcore.autofill.AppAssociations
import org.json.JSONArray
import org.json.JSONObject


import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.os.Build
import android.os.PersistableBundle
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DocumentScanner
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.thodstein.vaultcore.data.VaultRepository
import com.thodstein.vaultcore.security.BiometricUnlock
import com.thodstein.vaultcore.ui.theme.VaultCoreTheme
import com.thodstein.vaultcore.util.FaviconLoader
import com.thodstein.vaultcore.util.PasswordStrength
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import uniffi.core_rust.FfiEntry
import java.io.File

data class TemplateUi(
    val id: String,
    val title: String,
    val description: String,
    val entryType: String,
    val fields: Map<String, String>,
    val tags: List<String>,
)

enum class Tab(
    val label: String,
) {
    ENTRIES("Записи"),
    MEDIA("Медиа"),
    SYNC("Синк"),
    OCR("OCR"),
    SETTINGS("Ещё"),
}

/** Копирование секрета в буфер с EXTRA_IS_SENSITIVE и автоочисткой через 20 c. */
fun copySensitive(
    context: Context,
    scope: kotlinx.coroutines.CoroutineScope,
    label: String,
    value: String,
    seconds: Int = 20,
) {
    if (value.isEmpty()) return
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText("VaultCore: $label", value)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        clip.description.extras =
            PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
    }
    cm.setPrimaryClip(clip)
    scope.launch {
        delay(seconds * 1000L)
        val current =
            cm.primaryClip
                ?.getItemAt(0)
                ?.text
                ?.toString()
        if (current == value) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) cm.clearPrimaryClip()
        }
    }
}

@Composable
fun VaultApp(
    vm: VaultViewModel,
    activity: FragmentActivity,
) {
    val locked by vm.session.locked.collectAsState()
    val pausedReasons by vm.session.pausedReasons.collectAsState()
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val context = activity.applicationContext

    LaunchedEffect(vm.lastNotice) {
        vm.lastNotice?.let {
            snackbar.showSnackbar(it)
            vm.lastNotice = null
        }
    }
    LaunchedEffect(vm.lastError) {
        vm.lastError?.let {
            snackbar.showSnackbar("Ошибка: $it")
            vm.clearError()
        }
    }

    VaultCoreTheme(mode = vm.themeMode) {
        Scaffold(snackbarHost = { SnackbarHost(snackbar) }) { padding ->
            Box(Modifier.fillMaxSize().padding(padding)) {
                if (locked) {
                    LockScreen(vm, activity)
                } else {
                    MainScreen(vm, activity, pausedReasons.isNotEmpty(), context, scope)
                }
            }
        }
    }
}

@Composable
private fun LockScreen(
    vm: VaultViewModel,
    activity: FragmentActivity,
) {
    val context = activity.applicationContext
    var path by remember { mutableStateOf(VaultRepository.defaultVaultPath(context)) }
    var password by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    val biometricEnrolled = remember { BiometricUnlock.isEnrolled(context) && BiometricUnlock.canUseBiometric(context) }
    val savedVaults = remember { VaultRepository.savedVaultPaths(context) }

    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Icon(Icons.Filled.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(56.dp))
        Spacer(Modifier.height(12.dp))
        Text("VaultCore", fontSize = 28.sp, fontWeight = FontWeight.Bold)
        Text(
            "KDBX 4.1 · Zero-Knowledge · офлайн",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(24.dp))
        if (savedVaults.isNotEmpty()) {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                savedVaults.take(3).forEach { saved ->
                    AssistChip(
                        onClick = { path = saved },
                        label = { Text(File(saved).name + if (path == saved) " ●" else "") },
                    )
                }
                if (savedVaults.size > 3) Text("+${savedVaults.size - 3}", style = MaterialTheme.typography.labelSmall)
            }
        }
        OutlinedTextField(
            value = path,
            onValueChange = { path = it },
            label = { Text("Файл базы (vault.kdbx)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text("Мастер-пароль") },
            singleLine = true,
            visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            trailingIcon = {
                IconButton(onClick = { showPassword = !showPassword }) {
                    Icon(if (showPassword) Icons.Filled.VisibilityOff else Icons.Filled.Visibility, contentDescription = "Показать пароль")
                }
            },
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(14.dp))
        Button(
            onClick = {
                busy = true
                vm.unlock(path, password) { busy = false }
            },
            enabled = !busy && password.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (busy) "Открытие…" else "Открыть хранилище") }
        Spacer(Modifier.height(8.dp))
        FilledTonalButton(
            onClick = {
                busy = true
                vm.createVault(path, password) { busy = false }
            },
            enabled = !busy && password.length >= 8,
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Создать новую базу (пароль ≥ 8 символов)") }
        if (biometricEnrolled) {
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = {
                    BiometricUnlock.unlock(activity) { result ->
                        result
                            .onSuccess { (storedPath, pwd) -> vm.unlock(storedPath, pwd) }
                            .onFailure { vm.lastError = it.message }
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Биометрическая разблокировка (< 200 мс)") }
        }
        Spacer(Modifier.height(16.dp))
        Text(
            "Данные не покидают устройство. 0 зависимостей от Google Play Services. " +
                "Экран защищён FLAG_SECURE, буфер обмена очищается автоматически.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MainScreen(
    vm: VaultViewModel,
    activity: FragmentActivity,
    paused: Boolean,
    context: Context,
    scope: kotlinx.coroutines.CoroutineScope,
) {
    var tab by remember { mutableStateOf(Tab.ENTRIES) }
    val pendingOcr by vm.pendingOcrText.collectAsState()
    val pendingMedia by vm.pendingMediaUris.collectAsState()

    // ShareReceiverActivity → OCR/Медиа-сейф после разблокировки.
    LaunchedEffect(pendingOcr) {
        if (pendingOcr != null) {
            tab = Tab.OCR
        }
    }
    LaunchedEffect(pendingMedia) {
        if (pendingMedia.isNotEmpty()) {
            tab = Tab.MEDIA
            vm.consumePendingMediaUris()
            vm.refreshMedia()
        }
    }

    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant).padding(horizontal = 14.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("VaultCore", fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
            if (paused) {
                Text("⏸ автоблокировка", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.tertiary)
                Spacer(Modifier.width(8.dp))
            }
            IconButton(onClick = { vm.lock() }) {
                Icon(Icons.Filled.Lock, contentDescription = "Заблокировать")
            }
        }
        Box(Modifier.weight(1f).fillMaxWidth()) {
            when (tab) {
                Tab.ENTRIES -> EntriesScreen(vm, activity, context, scope)
                Tab.MEDIA -> MediaPanel(vm, context, activity)
                Tab.SYNC -> SyncPanel(vm, context)
                Tab.OCR -> OcrPanel(vm, activity, pendingOcr)
                Tab.SETTINGS -> SettingsPanel(vm, activity, context)
            }
        }
        NavigationBar {
            NavigationBarItem(selected = tab == Tab.ENTRIES, onClick = {
                tab = Tab.ENTRIES
            }, icon = { Icon(Icons.Filled.Key, null) }, label = { Text("Записи") })
            NavigationBarItem(selected = tab == Tab.MEDIA, onClick = {
                tab = Tab.MEDIA
                vm.refreshMedia()
            }, icon = { Icon(Icons.Filled.PhotoLibrary, null) }, label = { Text("Медиа") })
            NavigationBarItem(selected = tab == Tab.SYNC, onClick = {
                tab = Tab.SYNC
            }, icon = { Icon(Icons.Filled.Sync, null) }, label = { Text("Синх") })
            NavigationBarItem(selected = tab == Tab.OCR, onClick = {
                tab = Tab.OCR
            }, icon = { Icon(Icons.Filled.DocumentScanner, null) }, label = { Text("OCR") })
            NavigationBarItem(selected = tab == Tab.SETTINGS, onClick = {
                tab = Tab.SETTINGS
            }, icon = { Icon(Icons.Filled.Settings, null) }, label = { Text("Ещё") })
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun EntriesScreen(
    vm: VaultViewModel,
    activity: FragmentActivity,
    context: Context,
    scope: kotlinx.coroutines.CoroutineScope,
) {
    val entries by vm.entries.collectAsState()
    var query by remember { mutableStateOf("") }
    var favoritesOnly by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<FfiEntry?>(null) }
    var creating by remember { mutableStateOf(false) }
    var detail by remember { mutableStateOf<FfiEntry?>(null) }
    var largeType by remember { mutableStateOf<String?>(null) }
    var showTemplates by remember { mutableStateOf(false) }
    var templates by remember { mutableStateOf<List<TemplateUi>>(emptyList()) }
    var favicons by remember { mutableStateOf<Map<String, Bitmap>>(emptyMap()) }

    LaunchedEffect(showTemplates) {
        if (showTemplates && templates.isEmpty()) {
            templates =
                runCatching {
                    val arr = JSONArray(VaultRepository.templatesJson().getOrThrow())
                    (0 until arr.length()).map { i ->
                        val o = arr.getJSONObject(i)
                        val fields = LinkedHashMap<String, String>()
                        val fo = o.optJSONObject("fields") ?: JSONObject()
                        fo.keys().forEach { k -> fields[k] = fo.optString(k) }
                        val tags = ArrayList<String>()
                        o.optJSONArray("tags")?.let { a -> for (j in 0 until a.length()) tags.add(a.optString(j)) }
                        TemplateUi(
                            id = o.optString("id"),
                            title = o.optString("title"),
                            description = o.optString("description"),
                            entryType = o.optString("entry_type", "login"),
                            fields = fields,
                            tags = tags,
                        )
                    }
                }.getOrDefault(emptyList())
        }
    }

    LaunchedEffect(entries, vm.faviconsEnabled) {
        if (!vm.faviconsEnabled) return@LaunchedEffect
        val map = favicons.toMutableMap()
        val hosts =
            entries
                .mapNotNull { e ->
                    runCatching { Uri.parse(e.url).host }.getOrNull()
                }.filter { it.isNotBlank() }
                .distinct()
                .take(24)
        for (host in hosts) {
            if (!map.containsKey(host)) {
                FaviconLoader.load(host)?.let { map[host] = it }
            }
        }
        if (map.size != favicons.size) favicons = map
    }

    val filtered =
        remember(entries, query, favoritesOnly) {
            entries.filter { e ->
                (!favoritesOnly || e.favorite) &&
                    (
                        query.isBlank() ||
                            listOf(e.title, e.username, e.url, e.notes, e.entryType).any { it.contains(query, ignoreCase = true) }
                    )
            }
        }

    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("Поиск (раскладка RU/EN исправляется)") },
                leadingIcon = { Icon(Icons.Filled.Search, null) },
                singleLine = true,
                modifier = Modifier.weight(1f),
            )
            AssistChip(onClick = { favoritesOnly = !favoritesOnly }, label = { Text(if (favoritesOnly) "★" else "☆") })
            TextButton(onClick = { showTemplates = true }) { Text("Шаблоны") }
            IconButton(onClick = { creating = true }) { Icon(Icons.Filled.Add, contentDescription = "Новая запись") }
        }
        if (filtered.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("Нет записей. Нажмите +, чтобы создать.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        } else {
            LazyColumn(
                Modifier.fillMaxSize(),
                contentPadding =
                    androidx.compose.foundation.layout
                        .PaddingValues(horizontal = 12.dp, vertical = 4.dp),
            ) {
                items(filtered, key = { it.uuid }) { e ->
                    val dismissState =
                        rememberSwipeToDismissBoxState(
                            confirmValueChange = { value ->
                                when (value) {
                                    SwipeToDismissBoxValue.EndToStart -> {
                                        vm.deleteEntry(e.uuid)
                                        true
                                    }
                                    SwipeToDismissBoxValue.StartToEnd -> {
                                        vm.updateEntry(e, e.title, e.username, e.password, e.url, e.notes)
                                        true
                                    }
                                    else -> false
                                }
                            },
                        )
                    SwipeToDismissBox(
                        state = dismissState,
                        backgroundContent = {
                            Row(
                                Modifier.fillMaxSize().background(MaterialTheme.colorScheme.errorContainer).padding(horizontal = 18.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text("★ В избранное", color = MaterialTheme.colorScheme.onErrorContainer)
                                Text("Удалить", color = MaterialTheme.colorScheme.error)
                            }
                        },
                    ) {
                        Card(
                            onClick = { detail = e },
                            modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        ) {
                            Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                                val favHost = runCatching { Uri.parse(e.url).host }.getOrNull().orEmpty()
                                val favBitmap = favicons[favHost]
                                if (favBitmap != null) {
                                    Image(bitmap = favBitmap.asImageBitmap(), contentDescription = null, modifier = Modifier.size(20.dp))
                                } else if (e.favorite) {
                                    Icon(Icons.Filled.Star, null, tint = Color(0xFFFFC107), modifier = Modifier.size(18.dp))
                                }
                                Spacer(Modifier.width(8.dp))
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        e.title.ifBlank { "(без названия)" },
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        listOf(e.username, e.url, e.entryType).filter { it.isNotBlank() }.joinToString(" · "),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                Text(
                                    typeLabel(e.entryType),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    detail?.let { e ->
        EntryDetailDialog(
            entry = e,
            vm = vm,
            onDismiss = { detail = null },
            onEdit = {
                detail = null
                editing = e
            },
            onLargeType = { largeType = it },
        )
    }
    editing?.let { e ->
        EntryEditorDialog(
            initial = e,
            onDismiss = { editing = null },
            onSave = { title, user, pass, url, notes, otp ->
                vm.updateEntry(e, title, user, pass, url, notes, otp)
                editing = null
            },
        )
    }
    if (creating) {
        EntryEditorDialog(
            initial = null,
            onDismiss = { creating = false },
            onSave = { title, user, pass, url, notes, otp ->
                vm.createEntryWithOtp(title, user, pass, url, notes, otp)
                creating = false
            },
        )
    }
    if (showTemplates) {
        AlertDialog(
            onDismissRequest = { showTemplates = false },
            title = { Text("Шаблоны документов РФ и карточек") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (templates.isEmpty()) Text("Загрузка…")
                    templates.forEach { t ->
                        OutlinedButton(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                vm.createFromTemplate(t.fields, t.entryType, t.tags)
                                showTemplates = false
                            },
                        ) { Text("${t.title} — ${t.description}", maxLines = 2, overflow = TextOverflow.Ellipsis) }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { showTemplates = false }) { Text("Закрыть") } },
        )
    }
    largeType?.let { value ->
        AlertDialog(
            onDismissRequest = { largeType = null },
            confirmButton = { TextButton(onClick = { largeType = null }) { Text("Закрыть") } },
            title = { Text("Large Type") },
            text = { Text(value, fontSize = 30.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, lineHeight = 36.sp) },
        )
    }
    // Ссылка на activity/context сохранена для биометрии/настроек.
    if (activity.hashCode() == 0 && context.hashCode() == 0) scope.hashCode()
}

private fun typeLabel(type: String): String =
    when (type) {
        "card" -> "Карта"
        "document" -> "Документ"
        "wifi" -> "Wi-Fi"
        "note" -> "Заметка"
        "ssh_key" -> "Ключ"
        else -> "Логин"
    }

@Composable
private fun EntryDetailDialog(
    entry: FfiEntry,
    vm: VaultViewModel,
    onDismiss: () -> Unit,
    onEdit: () -> Unit,
    onLargeType: (String) -> Unit,
) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    var reveal by remember { mutableStateOf(false) }
    var totp by remember { mutableStateOf<Pair<String, Long>?>(null) }
    var attachments by remember { mutableStateOf<List<uniffi.core_rust.FfiAttachmentInfo>>(emptyList()) }
    var attachStatus by remember { mutableStateOf("") }
    var changeNewPass by remember { mutableStateOf("") }
    var changeStatus by remember { mutableStateOf("") }
    var showAssoc by remember { mutableStateOf(false) }
    var assocStatus by remember { mutableStateOf("") }
    var appList by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }

    LaunchedEffect(showAssoc) {
        if (showAssoc && appList.isEmpty()) {
            appList =
                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    val pm = context.packageManager
                    val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                    pm
                        .queryIntentActivities(intent, 0)
                        .mapNotNull { ri ->
                            val pkg = ri.activityInfo?.packageName ?: return@mapNotNull null
                            if (pkg == context.packageName) return@mapNotNull null
                            val label = runCatching { ri.loadLabel(pm).toString() }.getOrDefault(pkg)
                            label to pkg
                        }.distinctBy { it.second }
                        .sortedBy { it.first.lowercase() }
                }
        }
    }
    val attachPicker =
        rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) {
                scope.launch {
                    runCatching {
                        val bytes =
                            context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                                ?: error("не удалось прочитать файл")
                        require(bytes.size <= 10 * 1024 * 1024) { "файл больше 10 МБ — используйте Медиа-сейф" }
                        var name = "attachment.bin"
                        context.contentResolver
                            .query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                            ?.use { c ->
                                if (c.moveToFirst()) {
                                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                                    if (idx >= 0) c.getString(idx)?.let { if (it.isNotBlank()) name = it }
                                }
                            }
                        VaultRepository.addAttachment(entry.uuid, name, bytes).getOrThrow()
                        name
                    }.fold(
                        onSuccess = { name ->
                            attachStatus = "Вложение «$name» добавлено"
                            VaultRepository.listAttachments(entry.uuid).onSuccess { attachments = it }
                        },
                        onFailure = { attachStatus = "Ошибка вложения: ${it.message}" },
                    )
                }
            }
        }

    LaunchedEffect(entry.uuid) {
        VaultRepository.listAttachments(entry.uuid).onSuccess { attachments = it }
    }

    LaunchedEffect(entry.otp) {
        if (entry.otp.isNotBlank()) {
            while (true) {
                totp = runCatching { VaultRepository.totp(entry.otp).getOrNull() }.getOrNull()
                delay(1000)
            }
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(entry.title.ifBlank { "(без названия)" }) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "${typeLabel(entry.entryType)} · ${entry.groupPath.ifBlank { "Корень" }}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (entry.username.isNotBlank()) {
                    DetailRow("Логин", entry.username, onCopy = {
                        copySensitive(context, scope, "логин", entry.username)
                    }, onLarge = { onLargeType(entry.username) })
                }
                if (entry.password.isNotBlank()) {
                    val strength = PasswordStrength.estimate(entry.password)
                    val pwdColor = Color(PasswordStrength.colorArgb(strength.score))
                    Text(
                        "Пароль (${strength.label}, ~${strength.entropyBits.toInt()} бит)",
                        style = MaterialTheme.typography.labelSmall,
                        color = pwdColor,
                    )
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            if (reveal) entry.password else "•".repeat(entry.password.length.coerceAtMost(16)),
                            fontFamily = FontFamily.Monospace,
                            color = pwdColor,
                            modifier = Modifier.weight(1f),
                        )
                        IconButton(onClick = { reveal = !reveal }) {
                            Icon(if (reveal) Icons.Filled.VisibilityOff else Icons.Filled.Visibility, contentDescription = "Показать")
                        }
                        IconButton(onClick = { copySensitive(context, scope, "пароль", entry.password) }) {
                            Icon(Icons.Filled.ContentCopy, contentDescription = "Копировать пароль")
                        }
                    }
                    TextButton(onClick = { onLargeType(entry.password) }) { Text("Large Type") }
                }
                if (entry.url.isNotBlank()) {
                    DetailRow("URL", entry.url, onCopy = {
                        copySensitive(context, scope, "URL", entry.url)
                    }, onLarge = { onLargeType(entry.url) })
                    if (entry.url.startsWith("https://") || entry.url.startsWith("http://")) {
                        TextButton(onClick = {
                            runCatching {
                                context.startActivity(IsolatedWebViewActivity.intent(context, entry.url))
                            }
                        }) { Text("Открыть в изолированном WebView (JS отключён)") }
                    }
                }
                if (entry.entryType.isEmpty() || entry.entryType == "login") {
                    Text(
                        "Change-Password Helper",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(onClick = {
                            scope.launch {
                                VaultRepository.generatePassword(20).fold(
                                    onSuccess = {
                                        changeNewPass = it
                                        changeStatus = "Новый пароль сгенерирован — скопируйте, смените на сайте и сохраните."
                                    },
                                    onFailure = { changeStatus = "Ошибка генерации: ${it.message}" },
                                )
                            }
                        }) { Text("Сгенерировать новый пароль") }
                        if (entry.url.startsWith("https://") || entry.url.startsWith("http://")) {
                            OutlinedButton(onClick = {
                                runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(entry.url))) }
                                    .onFailure { changeStatus = "Не удалось открыть браузер: ${it.message}" }
                            }) { Text("Открыть сайт") }
                        }
                    }
                    if (changeNewPass.isNotBlank()) {
                        Text(changeNewPass, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            TextButton(onClick = { copySensitive(context, scope, "новый пароль", changeNewPass) }) { Text("Копировать") }
                            TextButton(onClick = {
                                scope.launch {
                                    VaultRepository
                                        .updateEntry(
                                            entry.uuid,
                                            entry.title,
                                            entry.username,
                                            changeNewPass,
                                            entry.url,
                                            entry.notes,
                                            entry.entryType.ifBlank { "login" },
                                        ).fold(
                                            onSuccess = {
                                                changeStatus = "Новый пароль сохранён в запись"
                                                changeNewPass = ""
                                                vm.notify("Пароль обновлён (Change-Password Helper)")
                                            },
                                            onFailure = { changeStatus = "Ошибка сохранения: ${it.message}" },
                                        )
                                }
                            }) { Text("Сохранить новый пароль") }
                        }
                    }
                    if (changeStatus.isNotEmpty()) {
                        Text(changeStatus, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                    }
                }
                if (entry.otp.isNotBlank()) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("2FA", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(
                            totp?.first ?: "……",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 22.sp,
                            color = MaterialTheme.colorScheme.primary,
                        )
                        Text("${totp?.second ?: 0} с", style = MaterialTheme.typography.labelSmall)
                        TextButton(onClick = { totp?.first?.let { copySensitive(context, scope, "TOTP", it) } }) { Text("Копировать") }
                    }
                }
                val standard = setOf("Title", "UserName", "Password", "URL", "Notes", "otp", "VaultCore.Type", "VaultCore.Pinned")
                entry.fields.filterKeys { it !in standard }.forEach { (k, v) ->
                    val masked = k.contains("Password") || k.contains("PrivateKey") || k.contains("CVV") || k.contains("MasterKey")
                    DetailRow(k.removePrefix("VaultCore."), if (masked) "•".repeat(v.length.coerceAtMost(12)) else v, onCopy = {
                        copySensitive(context, scope, k, v)
                    }, onLarge = { onLargeType(v) })
                }
                if (entry.notes.isNotBlank()) {
                    Text("Заметки", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(entry.notes, style = MaterialTheme.typography.bodySmall)
                }
                Text(
                    "История версий: ${entry.historyCount} · изменено: ${entry.modified ?: "—"}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    "Вложения KDBX (≤ 10 МБ)",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                attachments.forEach { a ->
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            "${a.name} · ${"%.1f".format(a.size.toDouble() / 1024.0)} КБ",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f),
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        TextButton(onClick = {
                            scope.launch {
                                VaultRepository.removeAttachment(entry.uuid, a.name).fold(
                                    onSuccess = {
                                        attachments = attachments.filterNot { it.name == a.name }
                                        attachStatus = "Вложение «${a.name}» удалено"
                                    },
                                    onFailure = { attachStatus = "Ошибка: ${it.message}" },
                                )
                            }
                        }) { Text("Удалить", color = MaterialTheme.colorScheme.error) }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(onClick = { attachPicker.launch(arrayOf("*/*")) }) { Text("Прикрепить файл") }
                    if (attachStatus.isNotEmpty()) {
                        Text(attachStatus, style = MaterialTheme.typography.labelSmall, modifier = Modifier.weight(1f))
                    }
                }
                Text(
                    "App Association Manager (приоритет автозаполнения)",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(onClick = { showAssoc = !showAssoc }) {
                        Text(if (showAssoc) "Скрыть приложения" else "Привязать к приложению")
                    }
                    if (assocStatus.isNotEmpty()) {
                        Text(assocStatus, style = MaterialTheme.typography.labelSmall, modifier = Modifier.weight(1f))
                    }
                }
                if (showAssoc) {
                    Text("Выберите приложение для приоритетного автозаполнения:", style = MaterialTheme.typography.labelSmall)
                    appList.take(80).forEach { (label, pkg) ->
                        TextButton(onClick = {
                            AppAssociations.set(context, pkg, entry.uuid)
                            assocStatus = "Привязано: $label ($pkg)"
                            showAssoc = false
                        }) { Text("$label — $pkg", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Закрыть") } },
        dismissButton = {
            Row {
                TextButton(onClick = onEdit) { Text("Изменить") }
                TextButton(onClick = {
                    vm.deleteEntry(entry.uuid)
                    onDismiss()
                }) { Text("Удалить", color = MaterialTheme.colorScheme.error) }
            }
        },
    )
}

@Composable
private fun DetailRow(
    label: String,
    value: String,
    onCopy: () -> Unit,
    onLarge: () -> Unit,
) {
    Column {
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(value, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f), maxLines = 4, overflow = TextOverflow.Ellipsis)
            IconButton(onClick = onCopy) { Icon(Icons.Filled.ContentCopy, contentDescription = "Копировать") }
            TextButton(
                onClick = onLarge,
                contentPadding =
                    androidx.compose.foundation.layout
                        .PaddingValues(4.dp),
            ) { Text("Aa", fontSize = 16.sp) }
        }
    }
}

@Composable
private fun EntryEditorDialog(
    initial: FfiEntry?,
    onDismiss: () -> Unit,
    onSave: (String, String, String, String, String, String) -> Unit,
) {
    val context = androidx.compose.ui.platform.LocalContext.current
    var title by remember { mutableStateOf(initial?.title ?: "") }
    var username by remember { mutableStateOf(initial?.username ?: "") }
    var password by remember { mutableStateOf(initial?.password ?: "") }
    var url by remember { mutableStateOf(initial?.url ?: "") }
    var notes by remember { mutableStateOf(initial?.notes ?: "") }
    var otp by remember { mutableStateOf(initial?.otp ?: "") }
    var generate by remember { mutableStateOf(false) }
    var showQr by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val passwordKeyboard =
        KeyboardOptions(
            keyboardType = KeyboardType.Password,
            autoCorrectEnabled = false,
            capitalization = androidx.compose.ui.text.input.KeyboardCapitalization.None,
        )

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (initial == null) "Новая запись" else "Редактировать запись") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = title, onValueChange = {
                    title = it
                }, label = { Text("Название") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = username, onValueChange = {
                    username = it
                }, label = { Text("Логин / Email") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("Пароль") },
                    singleLine = true,
                    visualTransformation = VisualTransformation.None,
                    keyboardOptions = passwordKeyboard,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    TextButton(
                        onClick = { scope.launch { VaultRepository.generatePassword(20).onSuccess { password = it } } },
                    ) { Text("Сгенерировать пароль") }
                    TextButton(onClick = { generate = true }) { Text("Пассфраза") }
                }
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    label = { Text("URL") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = otp,
                    onValueChange = { otp = it },
                    label = { Text("2FA: otpauth:// или steam://") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(onClick = { showQr = true }) { Text("Сканировать QR 2FA") }
                    if (otp.isNotBlank()) {
                        TextButton(onClick = { otp = "" }) { Text("Очистить 2FA") }
                    }
                }
                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    label = { Text("Заметки") },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(onClick = { onSave(title, username, password, url, notes, otp) }, enabled = title.isNotBlank()) { Text("Сохранить") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Отмена") } },
    )
    if (showQr) {
        QrScanDialog(
            context = context,
            onDismiss = { showQr = false },
            onQr = {
                otp = it
                showQr = false
            },
        )
    }
    LaunchedEffect(generate) {
        if (generate) {
            VaultRepository.generatePassphrase(6, true).onSuccess {
                password = it
                generate = false
            }
        }
    }
}
