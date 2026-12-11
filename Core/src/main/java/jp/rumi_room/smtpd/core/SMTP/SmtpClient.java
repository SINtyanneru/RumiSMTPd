package jp.rumi_room.smtpd.core.SMTP;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

import jp.rumi_room.smtpd.core.Main;
import su.rumishistem.rumi_java_logger.SeverityLevel;

/**
 * 宛先MTAへSMTPで配送するクライアント。
 * 宛先ごとに DONE（完了）/ RETRY（一時失敗）/ FAILED（恒久失敗）を返す。
 */
public class SmtpClient {
	public final static String RESULT_DONE = "done";
	public final static String RESULT_RETRY = "retry";
	public final static String RESULT_FAILED = "failed";

	public static class DeliverResult {
		//接続してMAILまで進めたか（falseなら次のMXを試す価値がある）
		public boolean connected;
		//接続先が恒久的に拒否したか（全MXがこれならFAILED扱い）
		public boolean permanent_refusal;
		//宛先 -> 結果
		public Map<String, String> rcpt_result;
		//宛先 -> 理由
		public Map<String, String> rcpt_reason;

		public DeliverResult() {
			rcpt_result = new HashMap<String, String>();
			rcpt_reason = new HashMap<String, String>();
		}
	}

	private static class Reply {
		public int code;
		public String text;
		public List<String> line_list;
	}

	/**
	 * 1つのMXへ配送を試みる
	 */
	public static DeliverResult deliver(MxResolver.MxHost mx, String from, List<String> rcpt_list, byte[] data) {
		DeliverResult result = new DeliverResult();
		for (String rcpt : rcpt_list) {
			result.rcpt_result.put(rcpt, RESULT_RETRY);
		}

		boolean tls_failed = false;
		for (int attempt = 0; attempt < 2; attempt++) {
			Socket socket = new Socket();
			try {
				socket.connect(new InetSocketAddress(mx.host(), mx.port()), 30 * 1000);
				socket.setSoTimeout(120 * 1000);
				BufferedInputStream in = new BufferedInputStream(socket.getInputStream());
				BufferedOutputStream out = new BufferedOutputStream(socket.getOutputStream());

				Reply greeting = read_reply(in);
				if (greeting.code >= 500) {
					result.permanent_refusal = true;
					result.rcpt_reason.putAll(reason_all(rcpt_list, greeting.text));
					close_quiet(socket);
					return result;
				}
				if (greeting.code != 220) {
					result.rcpt_reason.putAll(reason_all(rcpt_list, greeting.text));
					close_quiet(socket);
					return result;
				}

				Reply ehlo = ehlo(in, out, false);
				if (ehlo.code >= 400) {
					result.permanent_refusal = ehlo.code >= 500;
					result.rcpt_reason.putAll(reason_all(rcpt_list, ehlo.text));
					close_quiet(socket);
					return result;
				}
				boolean tls_offered = has_extension(ehlo, "STARTTLS");

				if (tls_offered && tls_failed == false) {
					send_line(out, "STARTTLS");
					Reply starttls = read_reply(in);
					if (starttls.code == 220) {
						try {
							SSLSocket tls_socket = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(socket, mx.host(), mx.port(), true);
							//証明書のホスト名も検証する（検証失敗時は日和見TLSとして平文再試行に回る）
							javax.net.ssl.SSLParameters params = tls_socket.getSSLParameters();
							params.setEndpointIdentificationAlgorithm("HTTPS");
							tls_socket.setSSLParameters(params);
							tls_socket.setSoTimeout(120 * 1000);
							tls_socket.startHandshake();
							socket = tls_socket;
							in = new BufferedInputStream(socket.getInputStream());
							out = new BufferedOutputStream(socket.getOutputStream());
							ehlo = ehlo(in, out, true);
							if (ehlo.code >= 400) throw new IOException("EHLO after STARTTLS failed: " + ehlo.text);
						} catch (IOException ex) {
							//TLSが駄目なら平文でやり直す（日和見TLS）
							Main.logger.print(SeverityLevel.Warning, "STARTTLS失敗、平文で再接続: " + mx.host() + " " + ex.getMessage());
							tls_failed = true;
							close_quiet(socket);
							continue;
						}
					}
				}

				result.connected = true;
				boolean size_offered = has_extension(ehlo, "SIZE");

				String mail_command = "MAIL FROM:<" + from + ">";
				if (size_offered) mail_command += " SIZE=" + data.length;
				send_line(out, mail_command);
				Reply mail_reply = read_reply(in);
				if (mail_reply.code >= 500) {
					for (String rcpt : rcpt_list) {
						result.rcpt_result.put(rcpt, RESULT_FAILED);
						result.rcpt_reason.put(rcpt, mail_reply.text);
					}
					quit(in, out, socket);
					return result;
				}
				if (mail_reply.code >= 400) {
					result.rcpt_reason.putAll(reason_all(rcpt_list, mail_reply.text));
					quit(in, out, socket);
					return result;
				}

				List<String> accepted_list = new ArrayList<String>();
				for (String rcpt : rcpt_list) {
					send_line(out, "RCPT TO:<" + rcpt + ">");
					Reply rcpt_reply = read_reply(in);
					if (rcpt_reply.code < 300) {
						accepted_list.add(rcpt);
					} else if (rcpt_reply.code >= 500) {
						result.rcpt_result.put(rcpt, RESULT_FAILED);
						result.rcpt_reason.put(rcpt, rcpt_reply.text);
					} else {
						result.rcpt_reason.put(rcpt, rcpt_reply.text);
					}
				}

				if (accepted_list.isEmpty() == false) {
					send_line(out, "DATA");
					Reply data_reply = read_reply(in);
					if (data_reply.code == 354) {
						write_data(out, data);
						Reply final_reply = read_reply(in);
						for (String rcpt : accepted_list) {
							if (final_reply.code < 300) {
								result.rcpt_result.put(rcpt, RESULT_DONE);
							} else if (final_reply.code >= 500) {
								result.rcpt_result.put(rcpt, RESULT_FAILED);
								result.rcpt_reason.put(rcpt, final_reply.text);
							} else {
								result.rcpt_reason.put(rcpt, final_reply.text);
							}
						}
					} else {
						for (String rcpt : accepted_list) {
							if (data_reply.code >= 500) {
								result.rcpt_result.put(rcpt, RESULT_FAILED);
							}
							result.rcpt_reason.put(rcpt, data_reply.text);
						}
					}
				}

				quit(in, out, socket);
				return result;
			} catch (IOException ex) {
				result.rcpt_reason.putAll(reason_all(rcpt_list, "connection error: " + ex.getMessage()));
				close_quiet(socket);
				return result;
			}
		}
		return result;
	}

	private static Map<String, String> reason_all(List<String> rcpt_list, String reason) {
		Map<String, String> map = new HashMap<String, String>();
		for (String rcpt : rcpt_list) map.put(rcpt, reason);
		return map;
	}

	private static Reply ehlo(BufferedInputStream in, BufferedOutputStream out, boolean after_tls) throws IOException {
		send_line(out, "EHLO " + LocalHost.name());
		Reply reply = read_reply(in);
		if (reply.code >= 500) {
			send_line(out, "HELO " + LocalHost.name());
			reply = read_reply(in);
		}
		return reply;
	}

	private static boolean has_extension(Reply ehlo, String name) {
		if (ehlo.line_list == null) return false;
		for (String line : ehlo.line_list) {
			String upper = line.toUpperCase();
			if (upper.length() > 4 && upper.substring(4).startsWith(name)) return true;
		}
		return false;
	}

	private static void write_data(BufferedOutputStream out, byte[] data) throws IOException {
		//行単位にCRLFへ揃えてドット詰めする（バイト列のまま扱う）
		int pos = 0;
		while (pos < data.length) {
			int end = pos;
			while (end < data.length && data[end] != '\n') end++;
			int line_end = end;
			if (line_end > pos && data[line_end - 1] == '\r') line_end--;
			if (line_end > pos && data[pos] == '.') out.write('.');
			out.write(data, pos, line_end - pos);
			out.write('\r');
			out.write('\n');
			pos = end + 1;
		}
		out.write('.');
		out.write('\r');
		out.write('\n');
		out.flush();
	}

	private static Reply read_reply(BufferedInputStream in) throws IOException {
		Reply reply = new Reply();
		reply.line_list = new ArrayList<String>();
		StringBuilder text = new StringBuilder();
		while (true) {
			String line = read_line(in);
			if (line == null) throw new IOException("connection closed");
			reply.line_list.add(line);
			if (text.length() > 0) text.append(" ");
			text.append(line);
			if (line.length() >= 4 && line.charAt(3) == '-') continue;
			break;
		}
		reply.text = text.toString();
		try {
			reply.code = Integer.parseInt(reply.text.substring(0, 3));
		} catch (Exception ex) {
			//壊れた応答を成功扱いしない（接続エラーとして再試行経路へ）
			throw new IOException("bad SMTP reply: " + reply.text);
		}
		if (reply.code < 200 || reply.code >= 600) {
			throw new IOException("bad SMTP reply code: " + reply.text);
		}
		return reply;
	}

	private static String read_line(BufferedInputStream in) throws IOException {
		StringBuilder sb = new StringBuilder();
		int b;
		boolean any = false;
		while ((b = in.read()) >= 0) {
			any = true;
			if (b == '\n') break;
			if (b != '\r') sb.append((char) b);
			if (sb.length() > 4096) break;
		}
		if (any == false) return null;
		return sb.toString();
	}

	private static void send_line(BufferedOutputStream out, String text) throws IOException {
		out.write(text.getBytes(StandardCharsets.ISO_8859_1));
		out.write('\r');
		out.write('\n');
		out.flush();
	}

	private static void quit(BufferedInputStream in, BufferedOutputStream out, Socket socket) {
		try {
			send_line(out, "QUIT");
			read_reply(in);
		} catch (IOException ex) {
			//切れていても構わない
		}
		close_quiet(socket);
	}

	private static void close_quiet(Socket socket) {
		try {
			socket.close();
		} catch (IOException ex) {
			//無視
		}
	}
}
