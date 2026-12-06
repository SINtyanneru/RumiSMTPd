package jp.rumi_room.smtpd.core.SMTP;

import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import jp.rumi_room.smtpd.api.Event.EventType.SMTPReceiveEvent;
import jp.rumi_room.smtpd.api.Internal.CoreAPI;
import jp.rumi_room.smtpd.api.Mailbox.MailboxProvider;
import jp.rumi_room.smtpd.api.Type.Plugin;
import jp.rumi_room.smtpd.core.Main;
import su.rumishistem.rumi_java_logger.SeverityLevel;

/**
 * 配送失敗の通知（バウンス）を差出人へ返す。
 * 差出人がローカルユーザーならメールボックスへ直接入れ、そうでなければキューへ。
 * 差出人が空（バウンス自身）の場合は捨てる（ループ防止）。
 */
public class Bounce {
	public static void send_bounce(String original_from, List<String> failed_rcpt_list, SendQueue.QueueMessage message, byte[] original_data) {
		if (original_from == null || original_from.isEmpty()) return;
		if (failed_rcpt_list.isEmpty()) return;

		byte[] bounce_data = build(original_from, failed_rcpt_list, message, original_data);

		//ローカルユーザーならメールボックスへ直接
		MailboxProvider provider = CoreAPI.mailbox_provider;
		if (provider != null) {
			boolean local = false;
			try {
				local = provider.prepare_receive(original_from, UUID.randomUUID().toString());
			} catch (Exception ex) {
				ex.printStackTrace();
			}
			if (local) {
				Plugin provider_plugin = CoreAPI.plugin_table.get(CoreAPI.mailbox_provider_id);
				if (provider_plugin != null && provider_plugin.smtp_event_listener().isPresent()) {
					try {
						provider_plugin.smtp_event_listener().get().on_receive(
							new SMTPReceiveEvent(original_from, UUID.randomUUID().toString(), bounce_data, "INBOX")
						);
						Main.logger.print(SeverityLevel.Ok, "バウンスを配送しました: " + original_from);
						return;
					} catch (Exception ex) {
						ex.printStackTrace();
						Main.logger.print(SeverityLevel.Error, "バウンス保存に失敗: " + original_from);
					}
				}
			}
		}

		//外部宛てはキューへ（差出人は空にして再バウンスを防ぐ）
		List<String> rcpt_list = new ArrayList<String>();
		rcpt_list.add(original_from);
		SendQueue.enqueue("", rcpt_list, bounce_data);
	}

	private static byte[] build(String original_from, List<String> failed_rcpt_list, SendQueue.QueueMessage message, byte[] original_data) {
		String hostname = LocalHost.name();
		StringBuilder sb = new StringBuilder();
		sb.append("From: MAILER-DAEMON@").append(hostname).append("\r\n");
		sb.append("To: ").append(original_from).append("\r\n");
		sb.append("Subject: Delivery Status Notification (Failure)\r\n");
		sb.append("Date: ").append(DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss Z", Locale.US).format(ZonedDateTime.now())).append("\r\n");
		sb.append("Message-ID: <").append(UUID.randomUUID().toString()).append("@").append(hostname).append(">\r\n");
		sb.append("MIME-Version: 1.0\r\n");
		sb.append("Content-Type: text/plain; charset=UTF-8\r\n");
		sb.append("\r\n");
		sb.append("This is the RumiSMTPd mail system at host ").append(hostname).append(".\r\n");
		sb.append("\r\n");
		sb.append("I'm sorry to have to inform you that your message could not\r\n");
		sb.append("be delivered to one or more recipients.\r\n");
		sb.append("\r\n");
		for (String rcpt : failed_rcpt_list) {
			String reason = message.rcpt_reason.get(rcpt);
			sb.append("<").append(rcpt).append(">: ");
			if (reason != null) sb.append(reason);
			sb.append("\r\n");
		}
		sb.append("\r\n");
		sb.append("----- Original message headers -----\r\n");
		sb.append(original_headers(original_data));
		return sb.toString().getBytes(StandardCharsets.UTF_8);
	}

	/**
	 * 元メールのヘッダー部だけを取り出す（最大50行）
	 */
	private static String original_headers(byte[] data) {
		String text = new String(data, StandardCharsets.ISO_8859_1);
		StringBuilder sb = new StringBuilder();
		String[] line_list = text.split("\n");
		int count = 0;
		for (String line : line_list) {
			if (line.trim().isEmpty()) break;
			sb.append(line.trim()).append("\r\n");
			count++;
			if (count >= 50) break;
		}
		return sb.toString();
	}
}
