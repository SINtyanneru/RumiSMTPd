package jp.rumi_room.smtpd.core.SMTP;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import jp.rumi_room.smtpd.core.Main;
import su.rumishistem.rumi_java_logger.SeverityLevel;

/**
 * 送信キューを定期的に見て配送するワーカー。
 * 一時失敗は間隔を空けて再試行し、期限切れ・恒久失敗はバウンスする。
 */
public class DeliveryWorker {
	//再試行の初期間隔（5分）。以降は2倍ずつ、最大4時間
	private final static long RETRY_BASE_MS = Long.getLong("rumismtpd.retry.base_ms", 5 * 60 * 1000L);
	private final static long RETRY_MAX_MS = 4 * 60 * 60 * 1000L;
	//キュー保持期限（4日）
	private final static long EXPIRE_MS = Long.getLong("rumismtpd.queue.expire_ms", 4L * 24 * 60 * 60 * 1000);
	//キューの確認間隔（10秒）
	private final static long SCAN_MS = Long.getLong("rumismtpd.queue.scan_ms", 10 * 1000L);

	public static void start() {
		SendQueue.cleanup_orphans();
		new Thread(new Runnable() {
			@Override
			public void run() {
				loop();
			}
		}).start();
		Main.logger.print(SeverityLevel.Ok, "SMTP送信ワーカーが起動しました。");
	}

	private static void loop() {
		while (true) {
			try {
				List<SendQueue.QueueMessage> message_list = SendQueue.due_message_list();
				for (SendQueue.QueueMessage message : message_list) {
					try {
						deliver_message(message);
					} catch (Exception ex) {
						//例外で試行回数が進まないと10秒間隔で無限再試行になるため、回数を進めて間隔を空ける
						ex.printStackTrace();
						Main.logger.print(SeverityLevel.Error, "配送処理でエラー: " + message.id);
						try {
							message.attempts++;
							long interval = RETRY_BASE_MS << Math.min(message.attempts - 1, 10);
							if (interval > RETRY_MAX_MS) interval = RETRY_MAX_MS;
							message.next_try = System.currentTimeMillis() + interval;
							SendQueue.save_meta(message);
						} catch (Exception ex2) {
							ex2.printStackTrace();
						}
					}
				}
			} catch (Exception ex) {
				ex.printStackTrace();
			}
			try {
				Thread.sleep(SCAN_MS);
			} catch (InterruptedException ex) {
				//無視して続ける
			}
		}
	}

	private static void deliver_message(SendQueue.QueueMessage message) throws IOException {
		byte[] data = SendQueue.load_data(message);
		long now = System.currentTimeMillis();
		boolean expired = now - message.created > EXPIRE_MS;

		//宛先をドメインごとにまとめる
		Map<String, List<String>> domain_map = new LinkedHashMap<String, List<String>>();
		for (String rcpt : message.pending_rcpt_list()) {
			String domain = domain_of(rcpt);
			List<String> list = domain_map.get(domain);
			if (list == null) {
				list = new ArrayList<String>();
				domain_map.put(domain, list);
			}
			list.add(rcpt);
		}

		for (Map.Entry<String, List<String>> entry : domain_map.entrySet()) {
			deliver_domain(message, entry.getKey(), entry.getValue(), data);
		}

		if (expired) {
			for (String rcpt : message.pending_rcpt_list()) {
				message.rcpt_state.put(rcpt, SendQueue.STATE_FAILED);
				message.rcpt_reason.put(rcpt, "delivery expired");
			}
		}

		message.attempts++;
		if (message.is_finished()) {
			List<String> failed_list = new ArrayList<String>();
			for (Map.Entry<String, String> entry : message.rcpt_state.entrySet()) {
				if (entry.getValue().equals(SendQueue.STATE_FAILED)) failed_list.add(entry.getKey());
			}
			SendQueue.delete(message);
			if (failed_list.isEmpty() == false) {
				Bounce.send_bounce(message.from, failed_list, message, data);
			}
			Main.logger.print(SeverityLevel.Ok, "配送完了: " + message.id + " (失敗 " + failed_list.size() + "件)");
		} else {
			long interval = RETRY_BASE_MS << Math.min(message.attempts - 1, 10);
			if (interval > RETRY_MAX_MS) interval = RETRY_MAX_MS;
			message.next_try = now + interval;
			SendQueue.save_meta(message);
			Main.logger.print(SeverityLevel.Warning, "配送を再試行します: " + message.id + " (" + message.attempts + "回目)");
		}
	}

	private static void deliver_domain(SendQueue.QueueMessage message, String domain, List<String> rcpt_list, byte[] data) {
		List<MxResolver.MxHost> mx_list = MxResolver.resolve(domain);
		boolean all_permanent = true;
		for (MxResolver.MxHost mx : mx_list) {
			SmtpClient.DeliverResult result = SmtpClient.deliver(mx, message.from, rcpt_list, data);
			if (result.connected) {
				for (String rcpt : rcpt_list) {
					String outcome = result.rcpt_result.get(rcpt);
					String reason = result.rcpt_reason.get(rcpt);
					if (reason != null) message.rcpt_reason.put(rcpt, reason);
					if (SmtpClient.RESULT_DONE.equals(outcome)) {
						message.rcpt_state.put(rcpt, SendQueue.STATE_DONE);
					} else if (SmtpClient.RESULT_FAILED.equals(outcome)) {
						message.rcpt_state.put(rcpt, SendQueue.STATE_FAILED);
					}
				}
				return;
			}
			if (result.permanent_refusal == false) all_permanent = false;
			for (String rcpt : rcpt_list) {
				String reason = result.rcpt_reason.get(rcpt);
				if (reason != null) message.rcpt_reason.put(rcpt, reason);
			}
		}
		//どのMXにも接続できなかった（全て恒久拒否なら失敗扱い）
		if (all_permanent) {
			for (String rcpt : rcpt_list) {
				message.rcpt_state.put(rcpt, SendQueue.STATE_FAILED);
			}
		}
	}

	private static String domain_of(String addr) {
		int at = addr.lastIndexOf('@');
		if (at < 0) return addr;
		return addr.substring(at + 1).toLowerCase();
	}
}
