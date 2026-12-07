package jp.rumi_room.smtpd.api.Internal;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import jp.rumi_room.smtpd.api.DkimConfig;
import jp.rumi_room.smtpd.api.MailSigner;
import jp.rumi_room.smtpd.api.Mailbox.MailboxProvider;
import jp.rumi_room.smtpd.api.Type.Plugin;

public class CoreAPI {
	public static LoggerHook logger_info_hook;
	public static LoggerHook logger_ok_hook;
	public static LoggerHook logger_failed_hook;

	//登録済みプラグイン（SMTPd.regist_pluginが書き込む）
	public static Map<String, Plugin> plugin_table = new HashMap<>();

	//メールボックス提供プラグイン（1つだけ。SMTPd.regist_mailbox_providerが書き込む）
	public static MailboxProvider mailbox_provider;
	public static String mailbox_provider_id;

	//読み込み中プラグインのディレクトリ（Coreがstart()の前に置く）
	public static Path loading_plugin_directory;

	//送信キューへの投入口（Coreが置く）
	public static SendHook send_hook;

	//送信メールへの署名プラグイン（1つだけ。SMTPd.regist_signerが書き込む）
	public static MailSigner signer;
	public static String signer_id;

	//このサーバーのホスト名（Coreが置く）
	public static String hostname;

	//DKIM署名の設定一覧（CoreのConfig.iniから置く）
	public static List<DkimConfig> dkim_config_list = List.of();

	//DMARC集計レポートの宛先（DNSへ公開する値の正本。CoreのConfig.iniから置く）
	public static String dmarc_rua = "";

	public static void set_logger_info_hook(LoggerHook hook) {
		logger_info_hook = hook;
	}

	public static void set_logger_ok_hook(LoggerHook hook) {
		logger_ok_hook = hook;
	}

	public static void set_logger_failed_hook(LoggerHook hook) {
		logger_failed_hook = hook;
	}

	public static void set_send_hook(SendHook hook) {
		send_hook = hook;
	}
}
