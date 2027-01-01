package dev.rs_pass.watch;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

public final class GeneratorActivity extends Activity {
    private static final long DISPLAY_MILLIS = 60_000;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final SecureRandom random = new SecureRandom();
    private final Runnable hide = this::hidePhrase;
    private ScrollView scroll;
    private LinearLayout content;
    private LinearLayout controls;
    private LinearLayout result;
    private boolean resumed;
    private int count = 6;

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        scroll = new ScrollView(this);
        scroll.setSaveEnabled(false);
        scroll.setFillViewport(true);
        content = column();
        content.setGravity(Gravity.CENTER_HORIZONTAL | Gravity.CENTER_VERTICAL);
        int horizontal = dp(26);
        int vertical = dp(18);
        content.setPadding(horizontal, vertical, horizontal, vertical);
        scroll.addView(content);
        setContentView(scroll);
        showControls();
    }

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
    }

    @Override
    protected void onPause() {
        resumed = false;
        hidePhrase();
        super.onPause();
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (!hasFocus) hidePhrase();
    }

    private void showControls() {
        controls = column();
        TextView title = text();
        title.setText(R.string.passphrase);
        title.setTextSize(16);
        controls.addView(title);

        TextView countLabel = text();
        LinearLayout choices = new LinearLayout(this);
        choices.setGravity(Gravity.CENTER);
        Button fewer = button(R.string.fewer_words, "−");
        Button more = button(R.string.more_words, "+");
        Runnable refresh = () -> {
            countLabel.setText(getString(R.string.word_count, count));
            fewer.setEnabled(count > 5);
            more.setEnabled(count < 8);
        };
        refresh.run();
        fewer.setOnClickListener(view -> { count--; refresh.run(); });
        more.setOnClickListener(view -> { count++; refresh.run(); });
        choices.addView(fewer);
        choices.addView(more);
        controls.addView(countLabel);
        controls.addView(choices);

        Button generate = new Button(this);
        generate.setText(R.string.generate_passphrase);
        TextView notice = text();
        notice.setText(R.string.word_list_unavailable);
        notice.setVisibility(View.GONE);
        generate.setOnClickListener(view -> generate(notice));
        controls.addView(generate);
        controls.addView(notice);
        Button about = new Button(this);
        about.setText(R.string.about);
        about.setOnClickListener(view -> new AlertDialog.Builder(this)
                .setTitle(R.string.about)
                .setMessage(R.string.eff_credit)
                .setPositiveButton(android.R.string.ok, null)
                .show());
        controls.addView(about);
        content.addView(controls);
    }

    private void generate(TextView notice) {
        if (!resumed || !hasWindowFocus()
                || getSystemService(KeyguardManager.class).isDeviceLocked()) return;
        List<String> words;
        try {
            words = loadWords();
        } catch (IOException ignored) {
            notice.setVisibility(View.VISIBLE);
            return;
        }
        notice.setVisibility(View.GONE);
        result = column();
        result.setSaveFromParentEnabled(false);
        for (int position = 1; position <= count; position++) {
            TextView word = text();
            word.setText(getString(R.string.numbered_word, position, words.get(random.nextInt(words.size()))));
            result.addView(word);
        }
        Button dismiss = new Button(this);
        dismiss.setText(R.string.hide);
        dismiss.setOnClickListener(view -> hidePhrase());
        result.addView(dismiss);
        controls.setVisibility(View.GONE);
        content.addView(result);
        scroll.scrollTo(0, 0);
        handler.postDelayed(hide, DISPLAY_MILLIS);
    }

    private void hidePhrase() {
        handler.removeCallbacks(hide);
        if (result == null) return;
        content.removeView(result);
        result = null;
        controls.setVisibility(View.VISIBLE);
        scroll.scrollTo(0, 0);
    }

    private List<String> loadWords() throws IOException {
        List<String> words = new ArrayList<>(7776);
        try (BufferedReader lines = new BufferedReader(new InputStreamReader(
                getAssets().open("eff_large_wordlist.txt"), StandardCharsets.UTF_8))) {
            String word;
            while ((word = lines.readLine()) != null) words.add(word);
        }
        if (words.size() != 7776) throw new IOException();
        return words;
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setGravity(Gravity.CENTER_HORIZONTAL);
        return layout;
    }

    private TextView text() {
        TextView view = new TextView(this);
        view.setGravity(Gravity.CENTER);
        return view;
    }

    private Button button(int label, String symbol) {
        Button button = new Button(this);
        button.setText(symbol);
        button.setContentDescription(getString(label));
        button.setMinimumWidth(dp(48));
        button.setMinWidth(dp(48));
        return button;
    }

    private int dp(int amount) {
        return Math.round(amount * getResources().getDisplayMetrics().density);
    }
}
