package jp.rumi_room.smtpd.core;

import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import jp.rumi_room.smtpd.api.Internal.CoreAPI;
import jp.rumi_room.smtpd.api.Mailbox.MailSummary;
import jp.rumi_room.smtpd.api.Mailbox.Mailbox;
import jp.rumi_room.smtpd.api.Mailbox.MailboxProvider;

/**
 * POP3サーバー（RFC 1939）。
 */
public class Pop3Server {
	private final int port;
	private final ExecutorService pool;
	private final String host;
	private final TlsUtil.Mode tls_mode;
	private final javax.net.ssl.SSLContext ssl_context;

	public Pop3Server(int port, int pool_size, String host, TlsUtil.Mode tls_mode, javax.net.ssl.SSLContext ssl_context) {
		this.port = port;
		this.pool = Executors.newFixedThreadPool(pool_size);
		this.host = host;
		this.tls_mode = tls_mode;
		this.ssl_context = ssl_context;
	}

	public void start() {
		Thread thread = new Thread(() -> {
			try {
				ServerSocket server = TlsUtil.server_socket(port, host, tls_mode, ssl_context);
				Main.logger.print(su.rumishistem.rumi_java_logger.SeverityLevel.Ok, "POP3サーバーを起動しました（ポート" + port + "）");

				Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
					@Override
					public void run() {
						try {
							server.close();
						} catch (IOException ex) {
						}
					}
				}));

				while (true) {
					Socket sock = server.accept();
					pool.submit(() -> new Pop3Session(sock, tls_mode, ssl_context).run());
				}
			} catch (IOException ex) {
				Main.logger.print(su.rumishistem.rumi_java_logger.SeverityLevel.Error, "POP3サーバー起動に失敗: " + ex.getMessage());
			}
		});
		thread.setDaemon(true);
		thread.start();
	}

	private static class Pop3Session {
		private Socket sock;
		private final TlsUtil.Mode tls_mode;
		private final javax.net.ssl.SSLContext ssl_context;
		private boolean tls_active;
		private BufferedReader reader;
		private OutputStream out;
		private String user;
		private Mailbox mailbox;
		private List<MailSummary> mail_list = new ArrayList<MailSummary>();
		private final Set<Integer> deleted_set = new HashSet<Integer>();
		private int auth_fail_count;

		Pop3Session(Socket sock, TlsUtil.Mode tls_mode, javax.net.ssl.SSLContext ssl_context) {
			this.sock = sock;
			this.tls_mode = tls_mode;
			this.ssl_context = ssl_context;
			this.tls_active = tls_mode == TlsUtil.Mode.TLS;
		}

		void run() {
			try {
				sock.setSoTimeout(10 * 60 * 1000);
				reader = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.ISO_8859_1));
				out = new BufferedOutputStream(sock.getOutputStream());
				send_line(out, "+OK RumiSMTPd POP3 ready");
				String line;
				while ((line = reader.readLine()) != null) {
					if (handle(line, out) == false) break;
				}
			} catch (IOException ex) {
				//切断は正常終了として扱う
			} finally {
				try {
					sock.close();
				} catch (IOException ex) {
					//閉じられなくても終わる
				}
			}
		}

		private boolean handle(String line, OutputStream out) throws IOException {
			String[] part_list = line.trim().split("\\s+", 2);
			String command = part_list[0].toUpperCase();
			String arg = part_list.length > 1 ? part_list[1].trim() : "";

			switch (command) {
				case "CAPA": {
					send_line(out, "+OK Capability list follows");
					send_line(out, "USER");
					send_line(out, "UIDL");
					send_line(out, "TOP");
					if (tls_mode == TlsUtil.Mode.STARTTLS && tls_active == false) {
						send_line(out, "STLS");
					}
					send_line(out, ".");
					return true;
				}
				case "STLS": {
					if (tls_mode != TlsUtil.Mode.STARTTLS || tls_active || mailbox != null) {
						send_line(out, "-ERR STLS not available");
						return true;
					}
					send_line(out, "+OK Begin TLS negotiation");
					sock = TlsUtil.upgrade(sock, ssl_context);
					reader = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.ISO_8859_1));
					//handleの引数outがフィールドを隠すためthis.で明示する
					this.out = new BufferedOutputStream(sock.getOutputStream());
					tls_active = true;
					user = null;
					return true;
				}
				case "USER": {
					//認証済み（TRANSACTION状態）での再認証は受け付けない（削除マークの持ち越し防止）
					if (mailbox != null) {
						send_line(out, "-ERR already authenticated");
						return true;
					}
					if (tls_mode == TlsUtil.Mode.STARTTLS && tls_active == false) {
						send_line(out, "-ERR TLS required");
						return true;
					}
					user = arg;
					send_line(out, "+OK");
					return true;
				}
				case "PASS": {
					if (mailbox != null) {
						send_line(out, "-ERR already authenticated");
						return true;
					}
					if (user == null) {
						send_line(out, "-ERR USER first");
						return true;
					}
					MailboxProvider provider = CoreAPI.mailbox_provider;
					if (provider == null || provider.authenticate(user, arg) == false) {
						auth_fail_count++;
						if (auth_fail_count >= 3) {
							send_line(out, "-ERR too many authentication failures");
							return false;
						}
						send_line(out, "-ERR authentication failed");
						return true;
					}
					mailbox = provider.open_mailbox(user);
					if (mailbox == null) {
						send_line(out, "-ERR mailbox unavailable");
						return true;
					}
					mail_list = mailbox.mail_list("INBOX");
					deleted_set.clear();
					send_line(out, "+OK mailbox has " + mail_list.size() + " messages");
					return true;
				}
				case "QUIT": {
					if (mailbox != null) {
						for (int index : deleted_set) {
							mailbox.delete_mail("INBOX", mail_list.get(index).id());
						}
					}
					send_line(out, "+OK bye");
					return false;
				}
				case "NOOP": {
					send_line(out, "+OK");
					return true;
				}
			}

			if (mailbox == null) {
				send_line(out, "-ERR not authenticated");
				return true;
			}

			switch (command) {
				case "STAT": {
					send_line(out, "+OK " + live_count() + " " + live_size());
					break;
				}
				case "LIST": {
					if (arg.isEmpty()) {
						send_line(out, "+OK " + live_count() + " messages (" + live_size() + " octets)");
						for (int i = 0; i < mail_list.size(); i++) {
							if (deleted_set.contains(i)) continue;
							send_line(out, (i + 1) + " " + mail_list.get(i).size());
						}
						send_line(out, ".");
					} else {
						Integer index = parse_index(arg);
						if (index == null) {
							send_line(out, "-ERR no such message");
						} else {
							send_line(out, "+OK " + (index + 1) + " " + mail_list.get(index).size());
						}
					}
					break;
				}
				case "UIDL": {
					if (arg.isEmpty()) {
						send_line(out, "+OK");
						for (int i = 0; i < mail_list.size(); i++) {
							if (deleted_set.contains(i)) continue;
							send_line(out, (i + 1) + " " + mail_list.get(i).id());
						}
						send_line(out, ".");
					} else {
						Integer index = parse_index(arg);
						if (index == null) {
							send_line(out, "-ERR no such message");
						} else {
							send_line(out, "+OK " + (index + 1) + " " + mail_list.get(index).id());
						}
					}
					break;
				}
				case "RETR": {
					Integer index = parse_index(arg);
					if (index == null) {
						send_line(out, "-ERR no such message");
						break;
					}
					send_mail(out, mail_list.get(index), -1);
					break;
				}
				case "TOP": {
					String[] top_part = arg.split("\\s+");
					Integer index = top_part.length >= 1 ? parse_index(top_part[0]) : null;
					int lines = 0;
					try {
						lines = top_part.length >= 2 ? Integer.parseInt(top_part[1]) : 0;
					} catch (NumberFormatException ex) {
						lines = 0;
					}
					if (index == null) {
						send_line(out, "-ERR no such message");
						break;
					}
					send_mail(out, mail_list.get(index), lines);
					break;
				}
				case "DELE": {
					Integer index = parse_index(arg);
					if (index == null) {
						send_line(out, "-ERR no such message");
					} else {
						deleted_set.add(index);
						send_line(out, "+OK message deleted");
					}
					break;
				}
				case "RSET": {
					deleted_set.clear();
					send_line(out, "+OK");
					break;
				}
				default: {
					send_line(out, "-ERR unknown command");
					break;
				}
			}
			return true;
		}

		private void send_mail(OutputStream out, MailSummary summary, int top_lines) throws IOException {
			InputStream in = mailbox.open_mail("INBOX", summary.id());
			if (in == null) {
				send_line(out, "-ERR message unavailable");
				return;
			}
			byte[] data = in.readAllBytes();
			in.close();
			if (top_lines >= 0) {
				int end = MailParse.header_end(data);
				int header_len = end < 0 ? data.length : end + 4;
				int body_lines = 0;
				int cut = header_len;
				while (cut < data.length && body_lines < top_lines) {
					if (data[cut] == '\n') body_lines++;
					cut++;
				}
				byte[] trimmed = new byte[cut];
				System.arraycopy(data, 0, trimmed, 0, cut);
				data = trimmed;
			}
			send_line(out, "+OK " + data.length + " octets");
			//行頭の.を二重化して送る
			int line_start = 0;
			for (int i = 0; i < data.length; i++) {
				if (i == line_start && data[i] == '.') out.write('.');
				out.write(data[i]);
				if (data[i] == '\n') line_start = i + 1;
			}
			if (data.length == 0 || data[data.length - 1] != '\n') send_line(out, "");
			send_line(out, ".");
			out.flush();
		}

		private Integer parse_index(String arg) {
			try {
				int number = Integer.parseInt(arg);
				int index = number - 1;
				if (index < 0 || index >= mail_list.size() || deleted_set.contains(index)) return null;
				return index;
			} catch (NumberFormatException ex) {
				return null;
			}
		}

		private int live_count() {
			return mail_list.size() - deleted_set.size();
		}

		private long live_size() {
			long size = 0;
			for (int i = 0; i < mail_list.size(); i++) {
				if (deleted_set.contains(i) == false) size += mail_list.get(i).size();
			}
			return size;
		}

		private void send_line(OutputStream out, String line) throws IOException {
			out.write((line + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
			out.flush();
		}
	}
}
