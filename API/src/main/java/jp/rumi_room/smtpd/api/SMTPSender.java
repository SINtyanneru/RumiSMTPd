package jp.rumi_room.smtpd.api;

import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import jp.rumi_room.smtpd.api.Internal.CoreAPI;

/**
 * メール送信の入口。
 * ここから送ったメールはCoreの送信キューに入り、宛先MXへ配送される。
 */
public class SMTPSender {
	/**
	 * 生のメールデータを送る（ヘッダー込みの完成形を渡すこと）
	 * @return キューに入れられたらtrue
	 */
	public static boolean send(String from, String to, byte[] data) {
		List<String> rcpt_list = new ArrayList<String>();
		rcpt_list.add(to);
		return send(from, rcpt_list, data);
	}

	/**
	 * 生のメールデータを送る（宛先複数）
	 * @return キューに入れられたらtrue
	 */
	public static boolean send(String from, List<String> rcpt_list, byte[] data) {
		if (CoreAPI.send_hook == null) return false;
		return CoreAPI.send_hook.send(from, rcpt_list, data);
	}

	/**
	 * テキストメールを送る（ヘッダーは自動で組み立てる）
	 * @return キューに入れられたらtrue
	 */
	public static boolean send_text(String from, String to, String subject, String body) {
		String hostname = CoreAPI.hostname;
		if (hostname == null) hostname = "localhost";

		StringBuilder sb = new StringBuilder();
		sb.append("From: ").append(from).append("\r\n");
		sb.append("To: ").append(to).append("\r\n");
		sb.append("Subject: ").append(encode_subject(subject)).append("\r\n");
		sb.append("Date: ").append(DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss Z", Locale.US).format(ZonedDateTime.now())).append("\r\n");
		sb.append("Message-ID: <").append(UUID.randomUUID().toString()).append("@").append(hostname).append(">\r\n");
		sb.append("MIME-Version: 1.0\r\n");
		sb.append("Content-Type: text/plain; charset=UTF-8\r\n");
		sb.append("Content-Transfer-Encoding: base64\r\n");
		sb.append("\r\n");
		String encoded_body = Base64.getMimeEncoder(76, "\r\n".getBytes(StandardCharsets.UTF_8)).encodeToString(body.getBytes(StandardCharsets.UTF_8));
		sb.append(encoded_body).append("\r\n");

		return send(from, to, sb.toString().getBytes(StandardCharsets.UTF_8));
	}

	/**
	 * 件名をヘッダー用に符号化する（ASCIIだけならそのまま）
	 */
	private static String encode_subject(String subject) {
		boolean ascii = true;
		for (int i = 0; i < subject.length(); i++) {
			char c = subject.charAt(i);
			if (c < 0x20 || c > 0x7e) {
				ascii = false;
				break;
			}
		}
		if (ascii) return subject;

		//RFC2047のB符号化（長い場合は複数の符号化語に分ける）
		String base64 = Base64.getEncoder().encodeToString(subject.getBytes(StandardCharsets.UTF_8));
		StringBuilder sb = new StringBuilder();
		int pos = 0;
		while (pos < base64.length()) {
			int end = Math.min(pos + 60, base64.length());
			if (pos > 0) sb.append("\r\n ");
			sb.append("=?UTF-8?B?").append(base64.substring(pos, end)).append("?=");
			pos = end;
		}
		return sb.toString();
	}
}
