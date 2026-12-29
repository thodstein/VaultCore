package com.thodstein.vaultcore.ui

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
import androidx.activity.ComponentActivity

/**
 * In-App Isolated WebView (SPEC v1.2+): просмотр URL из записи в изолированном контейнере.
 * JS, DOM storage, доступ к файлам/контенту, геолокация и смешанный контент отключены.
 * Переходы по внешним ссылкам не выводят из WebView и не передают данные в другие приложения.
 */
class IsolatedWebViewActivity : ComponentActivity() {
    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val url = intent.getStringExtra(EXTRA_URL).orEmpty().trim()
        val root =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
            }
        val web =
            WebView(this).apply {
                settings.javaScriptEnabled = false
                settings.domStorageEnabled = false
                settings.databaseEnabled = false
                settings.allowFileAccess = false
                settings.allowContentAccess = false
                settings.setGeolocationEnabled(false)
                settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    settings.safeBrowsingEnabled = true
                }
                webViewClient =
                    object : WebViewClient() {
                        override fun shouldOverrideUrlLoading(
                            view: WebView?,
                            request: android.webkit.WebResourceRequest?,
                        ): Boolean = true // только внутри WebView, без внешних intent-ов
                    }
            }
        val close =
            Button(this).apply {
                text = "Закрыть изолированный просмотр"
                setOnClickListener { finish() }
            }
        root.addView(close)
        root.addView(web, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(root)
        if (url.startsWith("https://") || url.startsWith("http://")) {
            web.loadUrl(url)
        }
    }

    companion object {
        const val EXTRA_URL = "vc_isolated_url"

        fun intent(
            context: Context,
            url: String,
        ): Intent = Intent(context, IsolatedWebViewActivity::class.java).putExtra(EXTRA_URL, url)
    }
}
