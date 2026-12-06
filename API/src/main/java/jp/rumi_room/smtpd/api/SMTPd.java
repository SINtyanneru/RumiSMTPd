package jp.rumi_room.smtpd.api;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import jp.rumi_room.smtpd.api.Event.SMTPEventListener;
import jp.rumi_room.smtpd.api.Internal.CoreAPI;
import jp.rumi_room.smtpd.api.Type.Plugin;

public class SMTPd {
	private static Map<String, Plugin> plugin_table = new HashMap<>();


	/**
	 * プラグインを登録します
	 * (これをしないと動きません)
	 */
	public static void regist_plugin(String id, Optional<SMTPEventListener> smtp_event_listener) {
		plugin_table.put(id, new Plugin(
			id, smtp_event_listener
		));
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
