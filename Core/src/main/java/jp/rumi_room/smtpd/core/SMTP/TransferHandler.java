package jp.rumi_room.smtpd.core.SMTP;

import java.io.*;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;

import jp.rumi_room.smtpd.api.Event.EventType.SMTPConnectEvent;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPDataEndEvent;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPDisconnectEvent;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPMailFromEvent;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPReceiveEvent;
import jp.rumi_room.smtpd.api.Internal.CoreAPI;
import jp.rumi_room.smtpd.api.Mailbox.MailboxProvider;
import jp.rumi_room.smtpd.api.Type.Plugin;
import jp.rumi_room.smtpd.core.Main;
import su.rumishistem.rumi_java_logger.SeverityLevel;

public class TransferHandler {
	private final long MAX_SIZE = 524288000;
	//1行の最大文字数（ISO-8859-1なので文字数＝バイト数）
	private final static int MAX_LINE = 1000;

	private Socket socket;
	private final String session_id = UUID.randomUUID().toString();
	private BufferedInputStream in;
	private BufferedWriter out;
	//セッション全体の期限（スローロリス対策）
	private long session_deadline_ms;

	private String helo_domain;
	private String mail_from;
	private List<String> rcpt_list;
	private List<String> relay_rcpt_list;
	private String message_id;
	private String authenticated_user;
	private int auth_fail_count;
	private final boolean submission;
	private final jp.rumi_room.smtpd.core.TlsUtil.Mode tls_mode;
	private final javax.net.ssl.SSLContext ssl_context;
	private boolean tls_active;

	public TransferHandler(Socket socket, boolean submission, jp.rumi_room.smtpd.core.TlsUtil.Mode tls_mode, javax.net.ssl.SSLContext ssl_context) throws IOException {
		this.socket = socket;
		this.submission = submission;
		this.tls_mode = tls_mode;
		this.ssl_context = ssl_context;
		this.tls_active = tls_mode == jp.rumi_room.smtpd.core.TlsUtil.Mode.TLS;
		this.in = new BufferedInputStream(socket.getInputStream());
		this.out = new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(), "ISO-8859-1"));
		this.rcpt_list = new ArrayList<String>();
		this.relay_rcpt_list = new ArrayList<String>();
	}

	public void start() throws IOException {
		socket.setSoTimeout(5 * 60 * 1000);
		session_deadline_ms = System.currentTimeMillis() + 30 * 60 * 1000L;

		fire_connect();
		try {
			send("220 ESMTP RumiSMTPd zhunbi okke-");

			String line;
			while ((line = read_line()) != null) {
				if (System.currentTimeMillis() > session_deadline_ms) {
					send("421 4.4.2 Session timeout");
					return;
				}
				if (line.length() > MAX_LINE) {
					send("500 Line too long");
					continue;
				}

				String[] parts = line.split(" ");
				String command = parts[0].toUpperCase();

				switch (command) {
					case "HELO": {
						reset_transaction();
						helo_domain = parts.length >= 2 ? parts[1] : "";
						send("250 joukoso");
						break;
					}

					case "EHLO": {
						reset_transaction();
						helo_domain = parts.length >= 2 ? parts[1] : "";
						send("250-SIZE " + MAX_SIZE);
						if (tls_mode == jp.rumi_room.smtpd.core.TlsUtil.Mode.STARTTLS && tls_active == false) {
							send("250-STARTTLS");
						}
						if (CoreAPI.mailbox_provider != null && (tls_mode == jp.rumi_room.smtpd.core.TlsUtil.Mode.PLAIN || tls_active)) {
							send("250-AUTH PLAIN LOGIN");
						}
						send("250 RumiSMTPd");
						break;
					}

					case "STARTTLS": {
						if (tls_mode != jp.rumi_room.smtpd.core.TlsUtil.Mode.STARTTLS || tls_active) {
							send("454 4.7.0 TLS not available");
							break;
						}
						send("220 2.0.0 Ready to start TLS");
						socket = jp.rumi_room.smtpd.core.TlsUtil.upgrade(socket, ssl_context);
						this.in = new BufferedInputStream(socket.getInputStream());
						this.out = new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(), "ISO-8859-1"));
						tls_active = true;
						//TLS開始前の状態は捨てる（RFC 3207）
						reset_transaction();
						helo_domain = null;
						authenticated_user = null;
						break;
					}

					case "AUTH": {
						handle_auth(parts);
						break;
					}

					case "MAIL": {
						handle_mail(line);
						break;
					}

					case "RCPT": {
						handle_rcpt(line);
						break;
					}

					case "DATA": {
						if (handle_data() == false) return;
						break;
					}

					case "RSET": {
						reset_transaction();
						send("250 OK");
						break;
					}

					case "NOOP": {
						send("250 OK");
						break;
					}

					case "QUIT": {
						send("221 sainala");
						return;
					}

					default: {
						send("502 nani ittenda omae, korosuzo.");
						break;
					}
				}
			}
		} finally {
			fire_disconnect();
			socket.close();
		}
	}

	/**
	 * 1行読む（上限超過分は読み捨てる。無制限にメモリへ溜めない）。
	 * 戻り値の長さがMAX_LINEを超えていれば上限超過（呼び出し側で判定する）。
	 */
	private String read_line() throws IOException {
		StringBuilder sb = new StringBuilder();
		boolean any = false;
		int b;
		while ((b = in.read()) >= 0) {
			any = true;
			if (b == '\n') break;
			if (sb.length() <= MAX_LINE + 1) sb.append((char) b);
		}
		if (any == false) return null;
		String line = sb.toString();
		if (line.endsWith("\r")) line = line.substring(0, line.length() - 1);
		return line;
	}

	/**
	 * textに\r\nをつけて送りつける
	 */
	private void send(String text) throws IOException {
		out.write(text + "\r\n");
		out.flush();
	}

	/**
	 * Receivedヘッダーを作って先頭に付ける（RFC 5321/3848）
	 */
	private byte[] prepend_received(byte[] data) {
		String protocol = "ESMTP";
		if (tls_active && authenticated_user != null) protocol = "ESMTPSA";
		else if (tls_active) protocol = "ESMTPS";
		else if (authenticated_user != null) protocol = "ESMTPA";
		String from_host = (helo_domain == null || helo_domain.equals("")) ? "[" + remote_ip() + "]" : helo_domain;
		String date = java.time.ZonedDateTime.now().format(java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME);
		StringBuilder sb = new StringBuilder();
		sb.append("Received: from ").append(from_host).append(" ([").append(remote_ip()).append("])\r\n");
		sb.append("\tby ").append(CoreAPI.hostname).append(" with ").append(protocol);
		sb.append(" id ").append(message_id);
		int total_rcpt = rcpt_list.size() + relay_rcpt_list.size();
		if (total_rcpt == 1) {
			String rcpt = rcpt_list.isEmpty() ? relay_rcpt_list.get(0) : rcpt_list.get(0);
			sb.append("\r\n\tfor <").append(rcpt).append(">");
		}
		sb.append("; ").append(date).append("\r\n");
		byte[] head = sb.toString().getBytes(StandardCharsets.ISO_8859_1);
		byte[] out = new byte[head.length + data.length];
		System.arraycopy(head, 0, out, 0, head.length);
		System.arraycopy(data, 0, out, head.length, data.length);
		return out;
	}

	private void reset_transaction() {
		mail_from = null;
		rcpt_list.clear();
		relay_rcpt_list.clear();
		message_id = null;
	}

	/**
	 * "FROM:<addr>" 形式からアドレスを取り出す（形式が違えばnull）
	 */
	private String parse_path(String line, String prefix) {
		String upper = line.toUpperCase();
		int pos = upper.indexOf(prefix);
		if (pos < 0) return null;
		int start = line.indexOf('<', pos);
		int end = line.indexOf('>', pos);
		if (start < 0 || end < start) return null;
		return line.substring(start + 1, end);
	}

	private void handle_mail(String line) throws IOException {
		//提出側は認証必須（配送受け取り側は認証なしでローカル配送を受ける）
		if (submission && tls_mode == jp.rumi_room.smtpd.core.TlsUtil.Mode.STARTTLS && tls_active == false) {
			send("530 5.7.0 Must issue a STARTTLS command first");
			return;
		}
		if (submission && authenticated_user == null) {
			send("530 5.7.0 Authentication required");
			return;
		}

		String addr = parse_path(line, "FROM:");
		if (addr == null) {
			send("501 Syntax: MAIL FROM:<address>");
			return;
		}

		//プラグインへ判定を回す（denyされたら550）
		SMTPMailFromEvent event = new SMTPMailFromEvent(session_id, addr, helo_domain, remote_ip());
		fire_mail_from(event);
		if (event.is_denied()) {
			send("550 5.7.1 " + sanitize_reply(event.deny_reason()));
			return;
		}
		if (event.is_temp_failed()) {
			send("451 4.7.0 " + sanitize_reply(event.tempfail_reason()));
			return;
		}

		//SIZE=宣言の確認
		String upper = line.toUpperCase();
		int size_pos = upper.indexOf("SIZE=");
		if (size_pos >= 0) {
			String rest = line.substring(size_pos + 5).trim();
			int space = rest.indexOf(' ');
			if (space >= 0) rest = rest.substring(0, space);
			long declared_size;
			try {
				declared_size = Long.parseLong(rest);
			} catch (NumberFormatException ex) {
				send("501 Syntax: SIZE=<bytes>");
				return;
			}
			if (declared_size > MAX_SIZE) {
				send("552 Message size exceeds fixed limit");
				return;
			}
		}

		mail_from = addr;
		rcpt_list.clear();
		relay_rcpt_list.clear();
		message_id = UUID.randomUUID().toString();
		send("250 OK");
	}

	private void handle_rcpt(String line) throws IOException {
		if (mail_from == null) {
			send("503 Error: need MAIL command");
			return;
		}

		String addr = parse_path(line, "TO:");
		if (addr == null) {
			send("501 Syntax: RCPT TO:<address>");
			return;
		}

		MailboxProvider provider = CoreAPI.mailbox_provider;
		if (provider == null) {
			send("451 Mailbox provider is not available");
			return;
		}

		if (rcpt_list.size() + relay_rcpt_list.size() >= 100) {
			send("452 4.5.3 Too many recipients");
			return;
		}
		if (rcpt_list.contains(addr) || relay_rcpt_list.contains(addr)) {
			send("250 OK");
			return;
		}

		boolean ok;
		try {
			ok = provider.prepare_receive(addr, message_id);
		} catch (Exception ex) {
			ex.printStackTrace();
			send("451 Mailbox provider error");
			return;
		}
		if (ok) {
			rcpt_list.add(addr);
			send("250 OK");
			return;
		}

		//ローカルに居ない宛先は、認証済みで差出人が本人の場合だけ中継する
		if (authenticated_user != null && mail_from.equalsIgnoreCase(authenticated_user)) {
			relay_rcpt_list.add(addr);
			send("250 OK");
			return;
		}
		send("550 5.1.1 User unknown");
	}

	/**
	 * DATA本体を受け取る。falseを返したらセッション終了（途中で切れた場合）
	 */
	private boolean handle_data() throws IOException {
		if (mail_from == null || (rcpt_list.isEmpty() && relay_rcpt_list.isEmpty())) {
			send("503 Error: need MAIL and RCPT commands");
			return true;
		}

		send("354 End data with <CR><LF>.<CR><LF>");

		File tmp = File.createTempFile("rumismtpd-", ".eml");
		long size = 0;
		boolean too_long = false;
		boolean too_big = false;
		boolean terminated = false;
		long data_deadline_ms = System.currentTimeMillis() + 30 * 60 * 1000L;
		try (BufferedOutputStream file_out = new BufferedOutputStream(new FileOutputStream(tmp))) {
			String line;
			while ((line = read_line()) != null) {
				if (System.currentTimeMillis() > data_deadline_ms) {
					tmp.delete();
					send("421 4.4.2 DATA timeout");
					return false;
				}
				if (line.length() > MAX_LINE) {
					//上限超過の行があっても"."までは読み切ってから断る
					too_long = true;
					continue;
				}
				if (line.equals(".")) {
					terminated = true;
					break;
				}
				if (line.startsWith(".")) line = line.substring(1);
				size += line.length() + 2;
				if (size > MAX_SIZE) {
					//上限を超えた分は書かずに読み捨てる
					too_big = true;
					continue;
				}
				file_out.write(line.getBytes(StandardCharsets.ISO_8859_1));
				file_out.write('\r');
				file_out.write('\n');
			}
		}
		if (terminated == false) {
			tmp.delete();
			return false;
		}

		if (too_long) {
			tmp.delete();
			reset_transaction();
			send("500 Line too long");
			return true;
		}
		if (too_big) {
			tmp.delete();
			reset_transaction();
			send("552 Message size exceeds fixed limit");
			return true;
		}

		byte[] data = Files.readAllBytes(tmp.toPath());
		tmp.delete();

		//プラグインへ判定を回す（denyされたら550で配送しない）
		List<String> all_rcpt_list = new ArrayList<String>(rcpt_list);
		all_rcpt_list.addAll(relay_rcpt_list);
		SMTPDataEndEvent data_end_event = new SMTPDataEndEvent(session_id, mail_from, all_rcpt_list, remote_ip(), data);
		fire_data_end(data_end_event);
		if (data_end_event.is_denied()) {
			reset_transaction();
			send("550 5.7.1 " + sanitize_reply(data_end_event.deny_reason()));
			return true;
		}
		if (data_end_event.is_temp_failed()) {
			reset_transaction();
			send("451 4.7.0 " + sanitize_reply(data_end_event.tempfail_reason()));
			return true;
		}
		data = data_end_event.data();
		String folder = data_end_event.folder();

		//Receivedヘッダーを最上段に付ける
		data = prepend_received(data);

		//ローカル宛ては受信イベントを配る（メールボックス側の失敗は451で再送させる）
		if (rcpt_list.isEmpty() == false) {
			boolean delivered = fire_receive(data, folder);
			if (delivered == false) {
				reset_transaction();
				send("451 Mailbox provider error");
				return true;
			}
		}

		//中継宛ては送信キューへ
		if (relay_rcpt_list.isEmpty() == false) {
			boolean queued = SendQueue.enqueue(mail_from, relay_rcpt_list, data);
			if (queued == false) {
				reset_transaction();
				send("451 Queue error");
				return true;
			}
		}

		reset_transaction();
		send("250 OK");
		return true;
	}

	/**
	 * 受信イベントを全プラグインへ配る。
	 * メールボックス提供プラグインのリスナーで失敗したらfalseを返す
	 */
	private boolean fire_receive(byte[] data, String folder) {
		boolean delivered = true;
		for (String recipient : rcpt_list) {
			SMTPReceiveEvent event = new SMTPReceiveEvent(recipient, message_id, data, folder);

			//メールボックス提供プラグインへ先に渡す（保存の責任があるため）
			Plugin provider_plugin = CoreAPI.plugin_table.get(CoreAPI.mailbox_provider_id);
			if (provider_plugin == null || provider_plugin.smtp_event_listener().isEmpty()) {
				//保存先が無いのに250で受けて捨てない
				Main.logger.print(SeverityLevel.Error, "メールボックス提供プラグインがありません");
				delivered = false;
			} else {
				try {
					provider_plugin.smtp_event_listener().get().on_receive(event);
				} catch (Exception ex) {
					ex.printStackTrace();
					Main.logger.print(SeverityLevel.Error, "受信イベントでエラー: " + provider_plugin.id());
					delivered = false;
				}
			}

			//他のプラグインへも配る（失敗しても配送は止めない）
			for (Plugin plugin : CoreAPI.plugin_table.values()) {
				if (plugin.id().equals(CoreAPI.mailbox_provider_id)) continue;
				if (plugin.smtp_event_listener().isEmpty()) continue;
				try {
					plugin.smtp_event_listener().get().on_receive(event);
				} catch (Exception ex) {
					ex.printStackTrace();
					Main.logger.print(SeverityLevel.Error, "受信イベントでエラー: " + plugin.id());
				}
			}
		}
		return delivered;
	}

	private void handle_auth(String[] parts) throws IOException {
		//STARTTLSサーバーではTLS開始前に認証を受けない（平文パスワードを晒さない）
		if (tls_mode == jp.rumi_room.smtpd.core.TlsUtil.Mode.STARTTLS && tls_active == false) {
			send("530 5.7.0 Must issue a STARTTLS command first");
			return;
		}
		MailboxProvider provider = CoreAPI.mailbox_provider;
		if (provider == null) {
			send("502 AUTH is not available");
			return;
		}
		if (authenticated_user != null) {
			send("503 Already authenticated");
			return;
		}
		if (parts.length < 2) {
			send("501 Syntax: AUTH <mechanism>");
			return;
		}

		String mechanism = parts[1].toUpperCase();
		String username = null;
		String password = null;

		if (mechanism.equals("PLAIN")) {
			String encoded;
			if (parts.length >= 3) {
				encoded = parts[2];
			} else {
				send("334 ");
				encoded = read_line();
				if (encoded == null) return;
			}
			if (encoded.equals("*")) {
				send("501 Authentication cancelled");
				return;
			}
			String decoded;
			try {
				decoded = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8);
			} catch (IllegalArgumentException ex) {
				send("501 Malformed authentication input");
				return;
			}
			//形式は authzid \0 username \0 password
			String[] field_list = decoded.split("\0", -1);
			if (field_list.length != 3) {
				send("501 Malformed authentication input");
				return;
			}
			username = field_list[1];
			password = field_list[2];
		} else if (mechanism.equals("LOGIN")) {
			String encoded_user;
			if (parts.length >= 3) {
				encoded_user = parts[2];
			} else {
				send("334 VXNlcm5hbWU6");
				encoded_user = read_line();
				if (encoded_user == null) return;
			}
			if (encoded_user.equals("*")) {
				send("501 Authentication cancelled");
				return;
			}
			send("334 UGFzc3dvcmQ6");
			String encoded_pass = read_line();
			if (encoded_pass == null) return;
			if (encoded_pass.equals("*")) {
				send("501 Authentication cancelled");
				return;
			}
			try {
				username = new String(Base64.getDecoder().decode(encoded_user), StandardCharsets.UTF_8);
				password = new String(Base64.getDecoder().decode(encoded_pass), StandardCharsets.UTF_8);
			} catch (IllegalArgumentException ex) {
				send("501 Malformed authentication input");
				return;
			}
		} else {
			send("504 Unrecognized authentication type");
			return;
		}

		boolean ok;
		try {
			ok = provider.authenticate(username, password);
		} catch (Exception ex) {
			ex.printStackTrace();
			send("454 Authentication error");
			return;
		}
		if (ok) {
			authenticated_user = username;
			send("235 Authentication successful");
		} else {
			auth_fail_count++;
			if (auth_fail_count >= 3) {
				send("421 4.7.0 Too many authentication failures");
				throw new IOException("auth failure limit");
			}
			send("535 Authentication failed");
		}
	}

	//応答文へのCRLF注入を防ぐ（プラグイン由来の理由文を1行に潰す）
	private String sanitize_reply(String text) {
		if (text == null) return "Message rejected";
		String cleaned = text.replaceAll("[\r\n]+", " ").trim();
		if (cleaned.length() > 200) cleaned = cleaned.substring(0, 200);
		return cleaned.isEmpty() ? "Message rejected" : cleaned;
	}

	private String remote_ip() {
		InetSocketAddress address = (InetSocketAddress) socket.getRemoteSocketAddress();
		return address.getAddress().getHostAddress();
	}

	private void fire_mail_from(SMTPMailFromEvent event) {
		for (Plugin plugin : CoreAPI.plugin_table.values()) {
			if (plugin.smtp_event_listener().isEmpty()) continue;
			try {
				plugin.smtp_event_listener().get().on_mail_from(event);
			} catch (Exception ex) {
				//判定プラグインの例外を素通しにしない（451で再送させる）
				ex.printStackTrace();
				Main.logger.print(SeverityLevel.Error, "MAIL FROMイベントでエラー: " + plugin.id());
				event.tempfail("Temporary failure, try again later");
			}
			if (event.is_denied() || event.is_temp_failed()) break;
		}
	}

	private void fire_data_end(SMTPDataEndEvent event) {
		for (Plugin plugin : CoreAPI.plugin_table.values()) {
			if (plugin.smtp_event_listener().isEmpty()) continue;
			try {
				plugin.smtp_event_listener().get().on_data_end(event);
			} catch (Exception ex) {
				//判定プラグインの例外で配送を素通しにしない（451で再送させる。ecf1330の残り）
				ex.printStackTrace();
				Main.logger.print(SeverityLevel.Error, "DATA終端イベントでエラー: " + plugin.id());
				event.tempfail("Temporary failure, try again later");
			}
			//拒否・一時失敗が決まったら残りのプラグインへは回さない
			if (event.is_denied() || event.is_temp_failed()) break;
		}
	}

	private void fire_connect() {
		SMTPConnectEvent event = new SMTPConnectEvent(session_id, socket.getRemoteSocketAddress().toString());
		for (Plugin plugin : CoreAPI.plugin_table.values()) {
			if (plugin.smtp_event_listener().isEmpty()) continue;
			try {
				plugin.smtp_event_listener().get().on_connect(event);
			} catch (Exception ex) {
				ex.printStackTrace();
				Main.logger.print(SeverityLevel.Error, "接続イベントでエラー: " + plugin.id());
			}
		}
	}

	private void fire_disconnect() {
		SMTPDisconnectEvent event = new SMTPDisconnectEvent(session_id, socket.getRemoteSocketAddress().toString());
		for (Plugin plugin : CoreAPI.plugin_table.values()) {
			if (plugin.smtp_event_listener().isEmpty()) continue;
			try {
				plugin.smtp_event_listener().get().on_disconnect(event);
			} catch (Exception ex) {
				ex.printStackTrace();
				Main.logger.print(SeverityLevel.Error, "切断イベントでエラー: " + plugin.id());
			}
		}
	}
}
