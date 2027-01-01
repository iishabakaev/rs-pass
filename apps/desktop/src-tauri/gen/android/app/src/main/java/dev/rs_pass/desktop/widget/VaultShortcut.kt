package dev.rs_pass.desktop.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews
import dev.rs_pass.autofill.WIDGET_GENERATOR_ACTION
import dev.rs_pass.desktop.MainActivity
import dev.rs_pass.desktop.R

class VaultShortcut : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        val launch = Intent(context, MainActivity::class.java)
            .setAction(WIDGET_GENERATOR_ACTION)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val tap = PendingIntent.getActivity(context, 0, launch, PendingIntent.FLAG_IMMUTABLE)
        val content = RemoteViews(context.packageName, R.layout.vault_shortcut).apply {
            setOnClickPendingIntent(android.R.id.background, tap)
        }
        manager.updateAppWidget(ids, content)
    }
}
