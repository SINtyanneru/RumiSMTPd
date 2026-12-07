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
	 * 配送受け取り側SMTP
	 */
	public static class TransferSMTP {
		public static boolean Enable;
		public static int Port;
		public static int PoolSize;
	}

	/**
	 * 提出側SMTP
	 */
	public static class DeriverSMTP {
		public static boolean Enable;
		public static int Port;
		public static int PoolSize;
	}

	/**
	 * IMAP
	 */
	public static class IMAP {
		public static boolean Enable;
		public static int Port;
		public static int PoolSize;
	}

	/**
	 * POP
	 */
	public static class POP {
		public static boolean Enable;
		public static int Port;
		public static int PoolSize;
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
							System.err.println("Config.ini の数値が不正です: " + key + "=" + value);
							System.exit(1);
						}
					}
				}
			}
		} finally {
			br.close();
		}

		Object hostname = config.get("GENERAL.HOSTNAME");
		if (hostname != null) General.Hostname = (String)hostname;

		TransferSMTP.Enable = get_bool(config, "SMTP_TRANSFER.ENABLE");
		TransferSMTP.Port = get_int(config, "SMTP_TRANSFER.PORT");
		TransferSMTP.PoolSize = get_int(config, "SMTP_TRANSFER.POOL");

		DeriverSMTP.Enable = get_bool(config, "SMTP_DELIVER.ENABLE");
		DeriverSMTP.Port = get_int(config, "SMTP_DELIVER.PORT");
		DeriverSMTP.PoolSize = get_int(config, "SMTP_DELIVER.POOL");

		IMAP.Enable = get_bool(config, "IMAP.ENABLE");
		IMAP.Port = get_int(config, "IMAP.PORT");
		IMAP.PoolSize = get_int(config, "IMAP.POOL");

		POP.Enable = get_bool(config, "POP.ENABLE");
		POP.Port = get_int(config, "POP.PORT");
		POP.PoolSize = get_int(config, "POP.POOL");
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
		return (int)value;
	}
}
