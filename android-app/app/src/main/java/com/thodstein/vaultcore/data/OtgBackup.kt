package com.thodstein.vaultcore.data

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Холодный бэкап на доверенный USB/OTG через Storage Access Framework (без GMS):
 * - ротация `vault_YYYYMMDD_HHMMSS.kdbx` (хранится до 10 копий);
 * - инкрементальное зеркало зашифрованных `.vcm`/`.vct` (сравнение размера/SHA-256);
 * - очистка старых копий KDBX в выбранном дереве документов.
 */
object OtgBackup {
    data class Report(
        val vaultCopyName: String?,
        val mediaCopied: Int,
        val mediaSkipped: Int,
        val bytesCopied: Long,
    )

    private fun sha256(data: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    private fun childrenByName(
        context: Context,
        treeUri: Uri,
        parentDocUri: Uri,
    ): Map<String, Uri> {
        val result = HashMap<String, Uri>()
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(parentDocUri, DocumentsContract.getDocumentId(parentDocUri))
        context.contentResolver
            .query(
                childrenUri,
                arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { c ->
                while (c.moveToNext()) {
                    val id = c.getString(0)
                    val name = c.getString(1) ?: continue
                    result[name] = DocumentsContract.buildDocumentUriUsingTree(treeUri, id)
                }
            }
        return result
    }

    private fun ensureDir(
        context: Context,
        treeUri: Uri,
        parentDocUri: Uri,
        name: String,
    ): Uri {
        childrenByName(context, treeUri, parentDocUri)[name]?.let { return it }
        val created =
            DocumentsContract.createDocument(
                context.contentResolver,
                parentDocUri,
                DocumentsContract.Document.MIME_TYPE_DIR,
                name,
            ) ?: error("Не удалось создать каталог $name на OTG")
        return created
    }

    suspend fun backupToTree(
        context: Context,
        treeUri: Uri,
    ): Result<Report> =
        withContext(Dispatchers.IO) {
            runCatching {
                val resolver = context.contentResolver
                val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
                val rootDocUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, rootDocId)
                var bytesCopied = 0L

                // 1. KDBX с ротацией.
                val vaultPath = VaultRepository.vaultPath ?: error("Хранилище не открыто")
                val vaultFile = File(vaultPath)
                if (!vaultFile.isFile) error("Файл базы не найден")
                val stamp =
                    SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US)
                        .apply { timeZone = TimeZone.getTimeZone("UTC") }
                        .format(Date())
                var name = "vault_$stamp.kdbx"
                val existing = childrenByName(context, treeUri, rootDocUri)
                var n = 1
                while (existing.containsKey(name)) {
                    name = "vault_${stamp}_${n++}.kdbx"
                }
                val vaultBytes = vaultFile.readBytes()
                val vaultDoc =
                    DocumentsContract.createDocument(
                        resolver,
                        rootDocUri,
                        "application/octet-stream",
                        name,
                    ) ?: error("Не удалось создать $name на OTG")
                resolver.openOutputStream(vaultDoc, "w")?.use { it.write(vaultBytes) }
                    ?: error("Не удалось записать $name на OTG")
                bytesCopied += vaultBytes.size

                // Ротация: оставить не более 10 vault_*.kdbx.
                val after = childrenByName(context, treeUri, rootDocUri)
                val oldCopies =
                    after.keys
                        .filter { it.startsWith("vault_") && it.endsWith(".kdbx") && it != name }
                        .sorted()
                if (oldCopies.size > 9) {
                    for (old in oldCopies.take(oldCopies.size - 9)) {
                        runCatching { DocumentsContract.deleteDocument(resolver, after[old]!!) }
                    }
                }

                // 2. Инкрементальное зеркало media-vault/.
                var copied = 0
                var skipped = 0
                val mediaDir = VaultRepository.mediaDir()
                val mediaFiles =
                    mediaDir
                        .listFiles()
                        ?.filter {
                            it.isFile && !it.name.startsWith(".") && (it.name.endsWith(".vcm") || it.name.endsWith(".vct"))
                        }.orEmpty()
                if (mediaFiles.isNotEmpty()) {
                    val remoteDir = ensureDir(context, treeUri, rootDocUri, "media-vault")
                    val remoteChildren = childrenByName(context, treeUri, remoteDir).toMutableMap()
                    for (file in mediaFiles) {
                        val bytes = file.readBytes()
                        val sha = sha256(bytes)
                        val existingUri = remoteChildren[file.name]
                        var same = false
                        if (existingUri != null) {
                            val current =
                                runCatching { resolver.openInputStream(existingUri)?.use { it.readBytes() } }.getOrNull()
                            same = current != null && current.size == bytes.size && sha256(current) == sha
                        }
                        if (same) {
                            skipped++
                            continue
                        }
                        val target =
                            existingUri
                                ?: DocumentsContract.createDocument(
                                    resolver,
                                    remoteDir,
                                    "application/octet-stream",
                                    file.name,
                                )
                        if (target != null) {
                            resolver.openOutputStream(target, "wt")?.use { it.write(bytes) }
                            remoteChildren[file.name] = target
                            copied++
                            bytesCopied += bytes.size
                        }
                    }
                }
                Report(
                    vaultCopyName = name,
                    mediaCopied = copied,
                    mediaSkipped = skipped,
                    bytesCopied = bytesCopied,
                )
            }
        }
}
