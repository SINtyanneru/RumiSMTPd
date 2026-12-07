package jp.rumi_room.smtpd.api;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import jp.rumi_room.smtpd.api.Event.SMTPEventListener;
import jp.rumi_room.smtpd.api.Internal.CoreAPI;
import jp.rumi_room.smtpd.api.Mailbox.MailboxProvider;
import jp.rumi_room.smtpd.api.Type.Plugin;

public class SMTPd {
	private static Map<String, Plugin> plugin_table = new HashMap<>();


	/**
	 * プラグインを登録します
	 * (これをしないと動きません)
	 */
	public static void regist_plugin(String id, Optional<SMTPEventListener> smtp_event_listener) {
		Plugin plugin = new Plugin(
			id, smtp_event_listener, CoreAPI.loading_plugin_directory
		);
		plugin_table.put(id, plugin);
		CoreAPI.plugin_table.put(id, plugin);
	}

	/**
	 * メールボックス提供プラグインを登録します
	 * (登録できるのは1つだけで、既に登録済みならfalseを返します)
	 */
	public static boolean regist_mailbox_provider(String id, MailboxProvider provider) {
		synchronized (SMTPd.class) {
			if (CoreAPI.mailbox_provider != null) return false;
			CoreAPI.mailbox_provider = provider;
			CoreAPI.mailbox_provider_id = id;
			return true;
		}
	}

	/**
	 * 送信メールへの署名プラグインを登録します
	 * (登録できるのは1つだけで、既に登録済みならfalseを返します)
	 */
	public static boolean regist_signer(String id, MailSigner signer) {
		synchronized (SMTPd.class) {
			if (CoreAPI.signer != null) return false;
			CoreAPI.signer = signer;
			CoreAPI.signer_id = id;
			return true;
		}
	}

	/**
	 * プラグインのディレクトリを取得します
	 * (設定ファイルやデータ置き場はここに置いてください)
	 */
	public static Optional<Path> plugin_directory(String id) {
		Plugin plugin = plugin_table.get(id);
		if (plugin == null) return Optional.empty();
		return Optional.ofNullable(plugin.directory());
	}

	/**
	 * このサーバーのホスト名を取得します（Authentication-Results等に使います）
	 */
	public static String server_hostname() {
		return CoreAPI.hostname == null ? "localhost" : CoreAPI.hostname;
	}

	/**
	 * DKIM署名の設定一覧を取得します（CoreのConfig.iniの[DKIM_<domain>]）
	 */
	public static List<DkimConfig> dkim_config_list() {
		return CoreAPI.dkim_config_list;
	}

	/**
	 * DMARC集計レポートの宛先を取得します（DNSへ公開する値の正本）
	 */
	public static String dmarc_rua() {
		return CoreAPI.dmarc_rua;
	}

	/**
	 * ログを出力します
	 */
	public static void log_print_info(String id, String text) {
		CoreAPI.logger_info_hook.hook(id, text);
	}

	/**
	 * ログを出力します
	 */
	public static void log_print_ok(String id, String text) {
		CoreAPI.logger_ok_hook.hook(id, text);
	}

	/**
	 * ログを出力します
	 */
	public static void log_print_failed(String id, String text) {
		CoreAPI.logger_failed_hook.hook(id, text);
	}
}
