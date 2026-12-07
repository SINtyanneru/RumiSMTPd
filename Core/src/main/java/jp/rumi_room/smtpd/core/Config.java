package jp.rumi_room.smtpd.core;

import java.io.*;
import java.nio.file.*;
import java.util.*;

public class Config {
	/**
	 * 全般
	 */
	public static class General {
		//HELO名・Authentication-Results等に使う自ホスト名。空ならホスト名の自動取得
		public static String Hostname = "";
	}

	/**
	 * DKIM署名（[DKIM_<domain>]セクション。複数ドメイン可）
	 */
	public static class Dkim {
		public record Entry(String domain, String selector, String key_path) {
		}

		public static List<Entry> entry_list = List.of();
	}

	/**
	 * DMARC（DNSへ公開する値の正本）
	 */
	public static class Dmarc {
		//集計レポートの宛先（rua）。空なら公開しない
		public static String Rua = "";
	}

	/**
	 * TLS証明書の既定（NGINXのhttpレベルのssl_certificate相当）
	 */
	public static class Tls {
		public static String Certificate = "";
		public static String CertificateKey = "";
	}

	/**
	 * 配送受け取り側SMTP
	 */
	public static class TransferSMTP {
		public static boolean Enable;
		public static int Port;
		public static int PoolSize;
		//待ち受けアドレス（空なら全インターフェース）
		public static String Host = "";
		//TLS方式（空=平文 / TLS=ポート自体がTLS / STARTTLS）
		public static String Tls = "";
		//証明書・秘密鍵のパス（空なら[TLS]の既定を使う）
		public static String Certificate = "";
		public static String CertificateKey = "";
	}

	/**
	 * 提出側SMTP
	 */
	public static class DeriverSMTP {
		public static boolean Enable;
		public static int Port;
		public static int PoolSize;
		//待ち受けアドレス（空なら全インターフェース）
		public static String Host = "";
		//TLS方式（空=平文 / TLS=ポート自体がTLS / STARTTLS）
		public static String Tls = "";
		//証明書・秘密鍵のパス（空なら[TLS]の既定を使う）
		public static String Certificate = "";
		public static String CertificateKey = "";
	}

	/**
	 * IMAP
	 */
	public static class IMAP {
		public static boolean Enable;
		public static int Port;
		public static int PoolSize;
		//待ち受けアドレス（空なら全インターフェース）
		public static String Host = "";
		//TLS方式（空=平文 / TLS=ポート自体がTLS / STARTTLS）
		public static String Tls = "";
		//証明書・秘密鍵のパス（空なら[TLS]の既定を使う）
		public static String Certificate = "";
		public static String CertificateKey = "";
	}

	/**
	 * POP
	 */
	public static class POP {
		public static boolean Enable;
		public static int Port;
		public static int PoolSize;
		//待ち受けアドレス（空なら全インターフェース）
		public static String Host = "";
		//TLS方式（空=平文 / TLS=ポート自体がTLS / STARTTLS）
		public static String Tls = "";
		//証明書・秘密鍵のパス（空なら[TLS]の既定を使う）
		public static String Certificate = "";
		public static String CertificateKey = "";
	}

	public static void load() throws IOException {
		HashMap<String, Object> config = new HashMap<>();

		Path path = Path.of("./Config.ini");
		if (Files.exists(path) == false) {
			System.err.println("Config.ini がありません: " + path.toAbsolutePath());
			System.exit(1);
		}
		BufferedReader br = Files.newBufferedReader(path);

		try {
			String field = null;
			String line;
			while ((line = br.readLine()) != null) {
				line = line.trim();
				if (line.equals("")) continue;
				if (line.startsWith("#") || line.startsWith(";")) continue;

				if (line.startsWith("[") && line.endsWith("]")) {
					field = line.substring(1, line.length() - 1).trim();
				} else {
					int index = line.indexOf('=');
					if (index < 0) {
						System.err.println("Config.ini の行が不正です: " + line);
						System.exit(1);
					}
					String key = field + "." + line.substring(0, index).trim();
					String value = line.substring(index + 1).trim();

					if (value.startsWith("\"") && value.endsWith("\"")) {
						config.put(key, value.substring(1, value.length() - 1));
					} else if (value.equals("true") || value.equals("false")) {
						config.put(key, value.equals("true"));
					} else {
						try {
							config.put(key, Integer.parseInt(value));
						} catch (NumberFormatException ex) {
							//数値でなければ文字列として受ける
							config.put(key, value);
						}
					}
				}
			}
		} finally {
			br.close();
		}

		Object hostname = config.get("GENERAL.HOSTNAME");
		if (hostname != null) General.Hostname = String.valueOf(hostname);

		Tls.Certificate = get_string_or_empty(config, "TLS.CERTIFICATE");
		Tls.CertificateKey = get_string_or_empty(config, "TLS.CERTIFICATE_KEY");

		String rua = get_string(config, "DMARC.RUA");
		if (rua != null) Dmarc.Rua = rua;

		//[DKIM_<domain>]セクションを集める（キーは DKIM_<domain>.SELECTOR の形）
		HashMap<String, String> dkim_selector = new HashMap<>();
		HashMap<String, String> dkim_key = new HashMap<>();
		for (String key : config.keySet()) {
			if (key.startsWith("DKIM_") == false) continue;
			int dot = key.lastIndexOf('.');
			String domain = key.substring(5, dot);
			String sub = key.substring(dot + 1);
			if (sub.equals("SELECTOR")) dkim_selector.put(domain, get_string(config, key));
			if (sub.equals("KEY")) dkim_key.put(domain, get_string(config, key));
		}
		ArrayList<Dkim.Entry> dkim_list = new ArrayList<>();
		for (String domain : dkim_selector.keySet()) {
			String key_path = dkim_key.get(domain);
			if (key_path == null) key_path = "dkim-" + domain + ".key";
			dkim_list.add(new Dkim.Entry(domain, dkim_selector.get(domain), key_path));
		}
		for (String domain : dkim_key.keySet()) {
			if (dkim_selector.containsKey(domain) == false) {
				System.err.println("Config.ini の [DKIM_" + domain + "] に SELECTOR がありません");
				System.exit(1);
			}
		}
		Dkim.entry_list = dkim_list;

		TransferSMTP.Enable = get_bool(config, "SMTP_TRANSFER.ENABLE");
		TransferSMTP.Port = get_int(config, "SMTP_TRANSFER.PORT");
		TransferSMTP.PoolSize = get_int(config, "SMTP_TRANSFER.POOL");
		TransferSMTP.Host = get_string_or_empty(config, "SMTP_TRANSFER.HOST");
		TransferSMTP.Tls = get_string_or_empty(config, "SMTP_TRANSFER.TLS");
		TransferSMTP.Certificate = get_string_or_empty(config, "SMTP_TRANSFER.CERTIFICATE");
		TransferSMTP.CertificateKey = get_string_or_empty(config, "SMTP_TRANSFER.CERTIFICATE_KEY");

		DeriverSMTP.Enable = get_bool(config, "SMTP_DELIVER.ENABLE");
		DeriverSMTP.Port = get_int(config, "SMTP_DELIVER.PORT");
		DeriverSMTP.PoolSize = get_int(config, "SMTP_DELIVER.POOL");
		DeriverSMTP.Host = get_string_or_empty(config, "SMTP_DELIVER.HOST");
		DeriverSMTP.Tls = get_string_or_empty(config, "SMTP_DELIVER.TLS");
		DeriverSMTP.Certificate = get_string_or_empty(config, "SMTP_DELIVER.CERTIFICATE");
		DeriverSMTP.CertificateKey = get_string_or_empty(config, "SMTP_DELIVER.CERTIFICATE_KEY");

		IMAP.Enable = get_bool(config, "IMAP.ENABLE");
		IMAP.Port = get_int(config, "IMAP.PORT");
		IMAP.PoolSize = get_int(config, "IMAP.POOL");
		IMAP.Host = get_string_or_empty(config, "IMAP.HOST");
		IMAP.Tls = get_string_or_empty(config, "IMAP.TLS");
		IMAP.Certificate = get_string_or_empty(config, "IMAP.CERTIFICATE");
		IMAP.CertificateKey = get_string_or_empty(config, "IMAP.CERTIFICATE_KEY");

		POP.Enable = get_bool(config, "POP.ENABLE");
		POP.Port = get_int(config, "POP.PORT");
		POP.PoolSize = get_int(config, "POP.POOL");
		POP.Host = get_string_or_empty(config, "POP.HOST");
		POP.Tls = get_string_or_empty(config, "POP.TLS");
		POP.Certificate = get_string_or_empty(config, "POP.CERTIFICATE");
		POP.CertificateKey = get_string_or_empty(config, "POP.CERTIFICATE_KEY");
	}

	//必須キーが無ければ明示的に落とす（黙って既定値で動かさない）
	private static boolean get_bool(HashMap<String, Object> config, String key) {
		Object value = config.get(key);
		if (value == null) {
			System.err.println("Config.ini にキーがありません: " + key);
			System.exit(1);
		}
		return (boolean)value;
	}

	private static int get_int(HashMap<String, Object> config, String key) {
		Object value = config.get(key);
		if (value == null) {
			System.err.println("Config.ini にキーがありません: " + key);
			System.exit(1);
		}
		if ((value instanceof Integer) == false) {
			System.err.println("Config.ini の数値が不正です: " + key + "=" + value);
			System.exit(1);
		}
		return (int)value;
	}

	private static String get_string(HashMap<String, Object> config, String key) {
		Object value = config.get(key);
		if (value == null) return null;
		return String.valueOf(value);
	}

	private static String get_string_or_empty(HashMap<String, Object> config, String key) {
		String value = get_string(config, key);
		return value == null ? "" : value;
	}
}
