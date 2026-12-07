package jp.rumi_room.smtpd.core;

import java.io.*;
import java.nio.file.*;
import java.util.*;

public class Config {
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
		BufferedReader br = Files.newBufferedReader(path);

		try {
			String field = null;
			String line;
			while ((line = br.readLine()) != null) {
				if (line.equals("")) continue;

				if (line.startsWith("[") && line.endsWith("]")) {
					field = line.substring(1, line.length() - 1);
				} else {
					int index = line.indexOf('=');
					String key = field + "." + line.substring(0, index);
					String value = line.substring(index + 1);

					if (value.startsWith("\"") && value.endsWith("\"")) {
						config.put(key, value.substring(1, value.length() - 1));
					} else if (value.equals("true") || value.equals("false")) {
						config.put(key, value.equals("true"));
					} else {
						config.put(key, Integer.parseInt(value));
					}
				}
			}
		} finally {
			br.close();
		}

		TransferSMTP.Enable = (boolean)config.get("SMTP_TRANSFER.ENABLE");
		TransferSMTP.Port = (int)config.get("SMTP_TRANSFER.PORT");
		TransferSMTP.PoolSize = (int)config.get("SMTP_TRANSFER.POOL");

		DeriverSMTP.Enable = (boolean)config.get("SMTP_DELIVER.ENABLE");
		DeriverSMTP.Port = (int)config.get("SMTP_DELIVER.PORT");
		DeriverSMTP.PoolSize = (int)config.get("SMTP_DELIVER.POOL");

		IMAP.Enable = (boolean)config.get("IMAP.ENABLE");
		IMAP.Port = (int)config.get("IMAP.PORT");
		IMAP.PoolSize = (int)config.get("IMAP.POOL");

		POP.Enable = (boolean)config.get("POP.ENABLE");
		POP.Port = (int)config.get("POP.PORT");
		POP.PoolSize = (int)config.get("POP.POOL");
	}
}
