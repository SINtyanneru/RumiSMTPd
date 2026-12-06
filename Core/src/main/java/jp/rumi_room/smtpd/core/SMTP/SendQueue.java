package jp.rumi_room.smtpd.core.SMTP;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import jp.rumi_room.smtpd.api.Internal.CoreAPI;
import jp.rumi_room.smtpd.core.Main;
import su.rumishistem.rumi_java_logger.SeverityLevel;

/**
 * 送信キュー（ファイル置き場）。
 * 1通につき <id>.eml（本文）と <id>.meta（配送状態）を置く。
 */
public class SendQueue {
	public final static String STATE_PENDING = "pending";
	public final static String STATE_DONE = "done";
	public final static String STATE_FAILED = "failed";

	private final static Path QUEUE_DIR = Path.of("queue");

	/**
	 * キューに入っているメール1通分
	 */
	public static class QueueMessage {
		public String id;
		public String from;
		public long created;
		public int attempts;
		public long next_try;
		//宛先 -> 状態（pending/done/failed）
		public Map<String, String> rcpt_state;
		//宛先 -> 失敗理由（バウンス文面用）
		public Map<String, String> rcpt_reason;

		public QueueMessage() {
			rcpt_state = new LinkedHashMap<String, String>();
			rcpt_reason = new LinkedHashMap<String, String>();
		}

		public List<String> pending_rcpt_list() {
			List<String> list = new ArrayList<String>();
			for (Map.Entry<String, String> entry : rcpt_state.entrySet()) {
				if (entry.getValue().equals(STATE_PENDING)) list.add(entry.getKey());
			}
			return list;
		}

		public boolean is_finished() {
			return pending_rcpt_list().isEmpty();
		}
	}

	/**
	 * メールをキューへ入れる
	 * @return 入れられたらtrue
	 */
	public static boolean enqueue(String from, List<String> rcpt_list, byte[] data) {
		//署名プラグインがあれば投入時に署名する（失敗したら無署名で送る）
		if (CoreAPI.signer != null) {
			try {
				data = CoreAPI.signer.sign(from, data);
			} catch (Exception ex) {
				ex.printStackTrace();
				Main.logger.print(SeverityLevel.Error, "署名に失敗（無署名で送信）: " + ex.getMessage());
			}
		}

		try {
			Files.createDirectories(QUEUE_DIR);
			String id = UUID.randomUUID().toString();
			Files.write(QUEUE_DIR.resolve(id + ".eml"), data);

			QueueMessage message = new QueueMessage();
			message.id = id;
			message.from = from;
			message.created = System.currentTimeMillis();
			message.attempts = 0;
			message.next_try = message.created;
			for (String rcpt : rcpt_list) {
				message.rcpt_state.put(rcpt, STATE_PENDING);
			}
			save_meta(message);
			return true;
		} catch (IOException ex) {
			ex.printStackTrace();
			Main.logger.print(SeverityLevel.Error, "送信キュー投入に失敗: " + ex.getMessage());
			return false;
		}
	}

	/**
	 * 配送時刻が来たメールを集める
	 */
	public static List<QueueMessage> due_message_list() {
		List<QueueMessage> list = new ArrayList<QueueMessage>();
		if (Files.isDirectory(QUEUE_DIR) == false) return list;
		long now = System.currentTimeMillis();
		try {
			DirectoryStream<Path> stream = Files.newDirectoryStream(QUEUE_DIR, "*.meta");
			try {
				for (Path path : stream) {
					QueueMessage message = load_meta(path);
					if (message == null) continue;
					if (message.next_try <= now) list.add(message);
				}
			} finally {
				stream.close();
			}
		} catch (IOException ex) {
			ex.printStackTrace();
		}
		return list;
	}

	public static byte[] load_data(QueueMessage message) throws IOException {
		return Files.readAllBytes(QUEUE_DIR.resolve(message.id + ".eml"));
	}

	public static void save_meta(QueueMessage message) throws IOException {
		StringBuilder sb = new StringBuilder();
		sb.append("from=").append(message.from).append("\n");
		sb.append("created=").append(message.created).append("\n");
		sb.append("attempts=").append(message.attempts).append("\n");
		sb.append("next=").append(message.next_try).append("\n");
		for (Map.Entry<String, String> entry : message.rcpt_state.entrySet()) {
			sb.append("rcpt=").append(entry.getKey()).append("|").append(entry.getValue());
			String reason = message.rcpt_reason.get(entry.getKey());
			if (reason != null) sb.append("|").append(reason.replace("\n", " "));
			sb.append("\n");
		}
		Path tmp = QUEUE_DIR.resolve(message.id + ".meta.tmp");
		Files.write(tmp, sb.toString().getBytes(StandardCharsets.UTF_8));
		Files.move(tmp, QUEUE_DIR.resolve(message.id + ".meta"), StandardCopyOption.REPLACE_EXISTING);
	}

	/**
	 * 対応する.metaが無い.eml（投入途中のクラッシュ等で残った孤児）を掃除する。
	 * 投入直後のファイルを消さないよう、1分以上経ったものだけ対象にする。
	 */
	public static void cleanup_orphans() {
		if (Files.isDirectory(QUEUE_DIR) == false) return;
		long cutoff = System.currentTimeMillis() - 60 * 1000L;
		try {
			DirectoryStream<Path> stream = Files.newDirectoryStream(QUEUE_DIR);
			try {
				for (Path path : stream) {
					String name = path.getFileName().toString();
					boolean orphan = false;
					if (name.endsWith(".eml")) {
						String id = name.substring(0, name.length() - 4);
						orphan = Files.exists(QUEUE_DIR.resolve(id + ".meta")) == false;
					} else if (name.endsWith(".meta.tmp")) {
						orphan = true;
					}
					if (orphan == false) continue;
					if (Files.getLastModifiedTime(path).toMillis() > cutoff) continue;
					Files.deleteIfExists(path);
					Main.logger.print(SeverityLevel.Warning, "送信キューの孤児ファイルを掃除しました: " + name);
				}
			} finally {
				stream.close();
			}
		} catch (IOException ex) {
			ex.printStackTrace();
		}
	}

	public static void delete(QueueMessage message) {
		try {
			Files.deleteIfExists(QUEUE_DIR.resolve(message.id + ".eml"));
			Files.deleteIfExists(QUEUE_DIR.resolve(message.id + ".meta"));
		} catch (IOException ex) {
			ex.printStackTrace();
		}
	}

	private static QueueMessage load_meta(Path path) {
		try {
			String name = path.getFileName().toString();
			QueueMessage message = new QueueMessage();
			message.id = name.substring(0, name.length() - 5);
			List<String> line_list = Files.readAllLines(path, StandardCharsets.UTF_8);
			for (String line : line_list) {
				int eq = line.indexOf('=');
				if (eq < 0) continue;
				String key = line.substring(0, eq);
				String value = line.substring(eq + 1);
				if (key.equals("from")) {
					message.from = value;
				} else if (key.equals("created")) {
					message.created = Long.parseLong(value);
				} else if (key.equals("attempts")) {
					message.attempts = Integer.parseInt(value);
				} else if (key.equals("next")) {
					message.next_try = Long.parseLong(value);
				} else if (key.equals("rcpt")) {
					String[] field_list = value.split("\\|", 3);
					if (field_list.length >= 2) {
						message.rcpt_state.put(field_list[0], field_list[1]);
						if (field_list.length == 3) message.rcpt_reason.put(field_list[0], field_list[2]);
					}
				}
			}
			if (message.from == null) return null;
			if (Files.exists(QUEUE_DIR.resolve(message.id + ".eml")) == false) return null;
			return message;
		} catch (Exception ex) {
			ex.printStackTrace();
			return null;
		}
	}
}
