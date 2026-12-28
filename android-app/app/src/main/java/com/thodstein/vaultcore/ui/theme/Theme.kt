package com.thodstein.vaultcore.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

enum class ThemeMode { LIGHT, DARK, AMOLED }

private val LightScheme =
    lightColorScheme(
        primary = Color(0xFF0F6CBD),
        onPrimary = Color.White,
        secondary = Color(0xFF4F6B8A),
        background = Color(0xFFF3F5F9),
        surface = Color(0xFFFFFFFF),
        surfaceVariant = Color(0xFFE7ECF4),
        onSurface = Color(0xFF16202F),
        onSurfaceVariant = Color(0xFF4A5568),
        error = Color(0xFFC4314B),
    )

private val DarkScheme =
    darkColorScheme(
        primary = Color(0xFF4CC2FF),
        onPrimary = Color(0xFF06121C),
        secondary = Color(0xFF9CC7E8),
        background = Color(0xFF10141C),
        surface = Color(0xFF181E29),
        surfaceVariant = Color(0xFF242C39),
        onSurface = Color(0xFFEEF1F6),
        onSurfaceVariant = Color(0xFF98A3B6),
        error = Color(0xFFFF6B81),
    )

private val AmoledScheme =
    darkColorScheme(
        primary = Color(0xFF7CF7C4),
        onPrimary = Color(0xFF00160D),
        secondary = Color(0xFF8ED4FF),
        background = Color(0xFF000000),
        surface = Color(0xFF000000),
        surfaceVariant = Color(0xFF121212),
        onSurface = Color(0xFFF2F2F2),
        onSurfaceVariant = Color(0xFF9A9A9A),
        error = Color(0xFFFF5C74),
    )

@Composable
fun VaultCoreTheme(
    mode: ThemeMode = if (isSystemInDarkTheme()) ThemeMode.DARK else ThemeMode.LIGHT,
    content: @Composable () -> Unit,
) {
    val scheme =
        when (mode) {
            ThemeMode.LIGHT -> LightScheme
            ThemeMode.DARK -> DarkScheme
            ThemeMode.AMOLED -> AmoledScheme
        }
    MaterialTheme(colorScheme = scheme, typography = Typography(), content = content)
}
