package jp.rumi_room.smtpd.core;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import jp.rumi_room.smtpd.api.Internal.CoreAPI;
import jp.rumi_room.smtpd.api.Mailbox.MailSummary;
import jp.rumi_room.smtpd.api.Mailbox.Mailbox;
import jp.rumi_room.smtpd.api.Mailbox.MailboxProvider;

/**
 * IMAPサーバー（RFC 3501の主要部分）。
 */
public class ImapServer {
	private final int port;
	private final ExecutorService pool;
	private final String host;
	private final TlsUtil.Mode tls_mode;
	private final javax.net.ssl.SSLContext ssl_context;

	public ImapServer(int port, int pool_size, String host, TlsUtil.Mode tls_mode, javax.net.ssl.SSLContext ssl_context) {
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
				Main.logger.print(su.rumishistem.rumi_java_logger.SeverityLevel.Ok, "IMAPサーバーを起動しました（ポート" + port + "）");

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
					pool.submit(() -> new ImapSession(sock, tls_mode, ssl_context).run());
				}
			} catch (IOException ex) {
				Main.logger.print(su.rumishistem.rumi_java_logger.SeverityLevel.Error, "IMAPサーバー起動に失敗: " + ex.getMessage());
			}
		});
		thread.setDaemon(true);
		thread.start();
	}

	private static class ImapSession {
		private Socket sock;
		private final TlsUtil.Mode tls_mode;
		private final javax.net.ssl.SSLContext ssl_context;
		private boolean tls_active;
		private InputStream in;
		private OutputStream out;
		private Mailbox mailbox;
		private String selected_folder;
		private boolean read_only;
		private List<MailSummary> mail_list = new ArrayList<MailSummary>();

		ImapSession(Socket sock, TlsUtil.Mode tls_mode, javax.net.ssl.SSLContext ssl_context) {
			this.sock = sock;
			this.tls_mode = tls_mode;
			this.ssl_context = ssl_context;
			this.tls_active = tls_mode == TlsUtil.Mode.TLS;
		}

		void run() {
			try {
				sock.setSoTimeout(30 * 60 * 1000);
				in = sock.getInputStream();
				out = new BufferedOutputStream(sock.getOutputStream());
				send_line("* OK RumiSMTPd IMAP ready");
				String line;
				while ((line = read_line()) != null) {
					if (handle(line) == false) break;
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

		private String capability_text() {
			String text = "IMAP4rev1 UIDPLUS MOVE IDLE NAMESPACE";
			if (tls_mode == TlsUtil.Mode.STARTTLS && tls_active == false) {
				text += " STARTTLS LOGINDISABLED";
			} else {
				text += " AUTH=PLAIN";
			}
			return text;
		}

		private boolean handle(String line) throws IOException {
			int space = line.indexOf(' ');
			if (space < 0) {
				send_line("* BAD invalid command");
				return true;
			}
			String tag = line.substring(0, space);
			String rest = line.substring(space + 1);
			int space2 = rest.indexOf(' ');
			String command = (space2 < 0 ? rest : rest.substring(0, space2)).toUpperCase();
			String args = space2 < 0 ? "" : rest.substring(space2 + 1);

			switch (command) {
				case "CAPABILITY": {
					send_line("* CAPABILITY " + capability_text());
					ok(tag, "CAPABILITY completed");
					return true;
				}
				case "STARTTLS": {
					if (tls_mode != TlsUtil.Mode.STARTTLS || tls_active || mailbox != null) {
						no(tag, "STARTTLS not available");
						return true;
					}
					ok(tag, "Begin TLS negotiation");
					sock = TlsUtil.upgrade(sock, ssl_context);
					in = sock.getInputStream();
					out = new BufferedOutputStream(sock.getOutputStream());
					tls_active = true;
					selected_folder = null;
					mail_list = new ArrayList<MailSummary>();
					return true;
				}
				case "NAMESPACE": {
					send_line("* NAMESPACE ((\"\" \".\")) NIL NIL");
					ok(tag, "NAMESPACE completed");
					return true;
				}
				case "NOOP": {
					if (selected_folder != null) refresh();
					ok(tag, "NOOP completed");
					return true;
				}
				case "LOGOUT": {
					send_line("* BYE logging out");
					ok(tag, "LOGOUT completed");
					return false;
				}
				case "LOGIN": {
					if (tls_mode == TlsUtil.Mode.STARTTLS && tls_active == false) {
						no(tag, "[PRIVACYREQUIRED] TLS required");
						return true;
					}
					List<Object> token_list = tokenize(args);
					if (token_list.size() < 2) {
						no(tag, "LOGIN requires user and password");
						return true;
					}
					login(tag, (String) token_list.get(0), (String) token_list.get(1));
					return true;
				}
				case "AUTHENTICATE": {
					if (tls_mode == TlsUtil.Mode.STARTTLS && tls_active == false) {
						no(tag, "[PRIVACYREQUIRED] TLS required");
						return true;
					}
					if (args.trim().equalsIgnoreCase("PLAIN") == false) {
						no(tag, "unsupported authentication mechanism");
						return true;
					}
					send_line("+ ");
					String encoded = read_line();
					if (encoded == null || encoded.equals("*")) {
						bad(tag, "AUTHENTICATE aborted");
						return true;
					}
					try {
						String decoded = new String(Base64.getDecoder().decode(encoded.trim()), StandardCharsets.UTF_8);
						String[] part_list = decoded.split("\0", -1);
						if (part_list.length < 3) {
							no(tag, "invalid PLAIN response");
							return true;
						}
						login(tag, part_list[1], part_list[2]);
					} catch (IllegalArgumentException ex) {
						no(tag, "invalid base64");
					}
					return true;
				}
			}

			if (mailbox == null) {
				no(tag, "not authenticated");
				return true;
			}

			switch (command) {
				case "LIST": return cmd_list(tag, args, false);
				case "LSUB": return cmd_list(tag, args, true);
				case "SUBSCRIBE": case "UNSUBSCRIBE": {
					ok(tag, command + " completed");
					return true;
				}
				case "SELECT": return cmd_select(tag, args, false);
				case "EXAMINE": return cmd_select(tag, args, true);
				case "STATUS": return cmd_status(tag, args);
				case "CREATE": {
					String folder = folder_arg(args);
					if (folder == null || mailbox.create_folder(folder) == false) {
						no(tag, "CREATE failed");
					} else {
						ok(tag, "CREATE completed");
					}
					return true;
				}
				case "DELETE": {
					String folder = folder_arg(args);
					if (folder == null || mailbox.delete_folder(folder) == false) {
						no(tag, "DELETE failed");
					} else {
						ok(tag, "DELETE completed");
					}
					return true;
				}
				case "RENAME": {
					List<Object> token_list = tokenize(args);
					if (token_list.size() < 2 || mailbox.rename_folder(decode_folder_name((String) token_list.get(0)), decode_folder_name((String) token_list.get(1))) == false) {
						no(tag, "RENAME failed");
					} else {
						ok(tag, "RENAME completed");
					}
					return true;
				}
				case "APPEND": return cmd_append(tag, args);
				case "CHECK": {
					ok(tag, "CHECK completed");
					return true;
				}
				case "CLOSE": {
					if (selected_folder != null && read_only == false) expunge(false);
					selected_folder = null;
					ok(tag, "CLOSE completed");
					return true;
				}
				case "EXPUNGE": {
					if (selected_folder == null || read_only) {
						no(tag, "EXPUNGE not allowed");
						return true;
					}
					expunge(true);
					ok(tag, "EXPUNGE completed");
					return true;
				}
				case "FETCH": return cmd_fetch(tag, args, false);
				case "STORE": return cmd_store(tag, args, false);
				case "SEARCH": return cmd_search(tag, args, false);
				case "COPY": return cmd_copy(tag, args, false, false);
				case "MOVE": return cmd_copy(tag, args, false, true);
				case "UID": return cmd_uid(tag, args);
				case "IDLE": return cmd_idle(tag);
				default: {
					bad(tag, "unknown command " + command);
					return true;
				}
			}
		}

		private void login(String tag, String user, String password) throws IOException {
			MailboxProvider provider = CoreAPI.mailbox_provider;
			if (provider == null || provider.authenticate(user, password) == false) {
				no(tag, "LOGIN failed");
				return;
			}
			mailbox = provider.open_mailbox(user);
			if (mailbox == null) {
				no(tag, "mailbox unavailable");
				return;
			}
			ok(tag, "LOGIN completed");
		}

		private boolean cmd_list(String tag, String args, boolean lsub) throws IOException {
			List<Object> token_list = tokenize(args);
			String pattern = token_list.size() >= 2 ? decode_folder_name((String) token_list.get(1)) : "*";
			String kind = lsub ? "LSUB" : "LIST";
			if (pattern.isEmpty()) {
				send_line("* " + kind + " (\\Noselect) \".\" \"\"");
				ok(tag, kind + " completed");
				return true;
			}
			for (String folder : mailbox.folder_list()) {
				if (match_pattern(folder, pattern) == false) continue;
				send_line("* " + kind + " (\\HasNoChildren) \".\" " + MailParse.nstring(encode_folder_name(folder)));
			}
			ok(tag, kind + " completed");
			return true;
		}

		private boolean match_pattern(String folder, String pattern) {
			String regex = "^";
			for (int i = 0; i < pattern.length(); i++) {
				char c = pattern.charAt(i);
				if (c == '*') regex += ".*";
				else if (c == '%') regex += "[^.]*";
				else regex += java.util.regex.Pattern.quote(String.valueOf(c));
			}
			regex += "$";
			return folder.matches(regex) || (pattern.equalsIgnoreCase("INBOX") && folder.equalsIgnoreCase("INBOX"));
		}

		private boolean cmd_select(String tag, String args, boolean examine) throws IOException {
			String folder = folder_arg(args);
			if (folder == null) {
				no(tag, "SELECT requires a mailbox");
				return true;
			}
			String actual = resolve_folder(folder);
			if (actual == null) {
				no(tag, "mailbox does not exist");
				return true;
			}
			selected_folder = actual;
			read_only = examine;
			refresh();
			send_line("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)");
			send_line("* " + mail_list.size() + " EXISTS");
			send_line("* 0 RECENT");
			//UNSEENは件数ではなく最初の未読メールのシーケンス番号（RFC3501）
			int first_unseen = -1;
			for (int i = 0; i < mail_list.size(); i++) {
				if (mail_list.get(i).flags().contains("\\Seen") == false) {
					first_unseen = i + 1;
					break;
				}
			}
			if (first_unseen > 0) send_line("* OK [UNSEEN " + first_unseen + "] first unseen");
			send_line("* OK [UIDVALIDITY " + mailbox.uid_validity(actual) + "] UIDs valid");
			send_line("* OK [UIDNEXT " + mailbox.uid_next(actual) + "] predicted next UID");
			send_line("* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] flags permitted");
			send_line(tag + " OK [" + (examine ? "READ-ONLY" : "READ-WRITE") + "] " + (examine ? "EXAMINE" : "SELECT") + " completed");
			return true;
		}

		private boolean cmd_status(String tag, String args) throws IOException {
			List<Object> token_list = tokenize(args);
			if (token_list.size() < 2) {
				no(tag, "STATUS requires mailbox and items");
				return true;
			}
			String folder = resolve_folder(decode_folder_name((String) token_list.get(0)));
			if (folder == null) {
				no(tag, "mailbox does not exist");
				return true;
			}
			String item_text = args.toUpperCase();
			List<MailSummary> list = mailbox.mail_list(folder);
			int unseen = 0;
			for (MailSummary summary : list) {
				if (summary.flags().contains("\\Seen") == false) unseen++;
			}
			StringBuilder sb = new StringBuilder();
			sb.append("* STATUS ").append(MailParse.nstring(encode_folder_name(folder))).append(" (");
			boolean first = true;
			if (item_text.contains("MESSAGES")) { sb.append(first ? "" : " ").append("MESSAGES ").append(list.size()); first = false; }
			if (item_text.contains("RECENT")) { sb.append(first ? "" : " ").append("RECENT 0"); first = false; }
			if (item_text.contains("UNSEEN")) { sb.append(first ? "" : " ").append("UNSEEN ").append(unseen); first = false; }
			if (item_text.contains("UIDNEXT")) { sb.append(first ? "" : " ").append("UIDNEXT ").append(mailbox.uid_next(folder)); first = false; }
			if (item_text.contains("UIDVALIDITY")) { sb.append(first ? "" : " ").append("UIDVALIDITY ").append(mailbox.uid_validity(folder)); first = false; }
			sb.append(")");
			send_line(sb.toString());
			ok(tag, "STATUS completed");
			return true;
		}

		private boolean cmd_append(String tag, String args) throws IOException {
			List<Object> token_list = tokenize(args);
			if (token_list.size() < 2) {
				no(tag, "APPEND requires mailbox and message");
				return true;
			}
			String folder = resolve_folder(decode_folder_name((String) token_list.get(0)));
			if (folder == null) {
				no(tag, "[TRYCREATE] mailbox does not exist");
				return true;
			}
			List<String> flags = new ArrayList<String>();
			byte[] data = null;
			for (int i = 1; i < token_list.size(); i++) {
				Object token = token_list.get(i);
				if (token instanceof byte[]) {
					data = (byte[]) token;
				} else if (token instanceof List) {
					for (Object flag : (List<?>) token) flags.add(String.valueOf(flag));
				}
			}
			if (data == null) {
				no(tag, "APPEND requires message literal");
				return true;
			}
			String mail_id = mailbox.append_mail(folder, data, flags);
			if (mail_id == null) {
				no(tag, "APPEND failed");
				return true;
			}
			long uid = 0;
			for (MailSummary summary : mailbox.mail_list(folder)) {
				if (summary.id().equals(mail_id)) uid = summary.uid();
			}
			send_line(tag + " OK [APPENDUID " + mailbox.uid_validity(folder) + " " + uid + "] APPEND completed");
			if (folder.equals(selected_folder)) refresh();
			return true;
		}

		private boolean cmd_fetch(String tag, String args, boolean uid_mode) throws IOException {
			if (selected_folder == null) {
				no(tag, "no mailbox selected");
				return true;
			}
			refresh();
			int space = args.indexOf(' ');
			if (space < 0) {
				no(tag, "FETCH requires set and items");
				return true;
			}
			String set_text = args.substring(0, space);
			String item_text = args.substring(space + 1).trim();
			List<Integer> index_list = parse_set(set_text, uid_mode);
			for (int index : index_list) {
				fetch_one(index, item_text, uid_mode);
			}
			ok(tag, "FETCH completed");
			return true;
		}

		private void fetch_one(int index, String item_text, boolean uid_mode) throws IOException {
			MailSummary summary = mail_list.get(index);
			String upper = item_text.toUpperCase();
			List<String> item_list = new ArrayList<String>();
			byte[] data = null;

			boolean want_flags = upper.contains("FLAGS") || upper.contains("ALL") || upper.contains("FULL") || upper.contains("FAST");
			boolean want_internal = upper.contains("INTERNALDATE") || upper.contains("ALL") || upper.contains("FULL") || upper.contains("FAST");
			boolean want_size = upper.contains("RFC822.SIZE") || upper.contains("ALL") || upper.contains("FULL") || upper.contains("FAST");
			boolean want_envelope = upper.contains("ENVELOPE") || upper.contains("ALL") || upper.contains("FULL");
			boolean want_bodystructure = upper.contains("BODYSTRUCTURE") || upper.contains("FULL");
			boolean want_body = false;
			for (String token : upper.replaceAll("[()]", " ").split("\\s+")) {
				if (token.equals("BODY")) want_body = true;
			}
			boolean want_uid = uid_mode || upper.contains("UID");

			if (want_flags) item_list.add("FLAGS (" + String.join(" ", summary.flags()) + ")");
			if (want_internal) item_list.add("INTERNALDATE " + MailParse.nstring(internal_date(summary.date())));
			if (want_size) item_list.add("RFC822.SIZE " + summary.size());
			if (want_uid) item_list.add("UID " + summary.uid());
			if (want_envelope) {
				data = read_mail(summary);
				item_list.add("ENVELOPE " + MailParse.envelope(data));
			}
			if (want_bodystructure) {
				if (data == null) data = read_mail(summary);
				item_list.add("BODYSTRUCTURE " + MailParse.bodystructure(data, true));
			}
			if (want_body) {
				if (data == null) data = read_mail(summary);
				item_list.add("BODY " + MailParse.bodystructure(data, false));
			}

			//BODY[...] / RFC822 系
			List<String> body_item_list = extract_body_items(upper);
			boolean seen_changed = false;
			for (String body_item : body_item_list) {
				if (data == null) data = read_mail(summary);
				boolean peek = body_item.startsWith("BODY.PEEK");
				String section = body_item;
				section = section.replace("BODY.PEEK", "BODY").replace("RFC822.TEXT", "BODY[TEXT]").replace("RFC822.HEADER", "BODY[HEADER]").replace("RFC822", "BODY[]");
				//部分取得 <offset.length>
				long partial_offset = -1;
				long partial_length = -1;
				int lt = section.indexOf('<');
				if (lt >= 0) {
					int gt = section.indexOf('>', lt);
					String partial_text = section.substring(lt + 1, gt < 0 ? section.length() : gt);
					section = section.substring(0, lt);
					int dot = partial_text.indexOf('.');
					try {
						partial_offset = Long.parseLong(dot < 0 ? partial_text : partial_text.substring(0, dot));
						if (dot >= 0) partial_length = Long.parseLong(partial_text.substring(dot + 1));
					} catch (NumberFormatException ex) {
						partial_offset = -1;
					}
				}
				int open = section.indexOf('[');
				int close = section.lastIndexOf(']');
				String spec = (open >= 0 && close > open) ? section.substring(open + 1, close) : "";
				byte[] section_data = MailParse.section(data, spec);
				String response_name = section;
				if (partial_offset >= 0) {
					int from = (int)Math.min(partial_offset, section_data.length);
					int to = partial_length < 0 ? section_data.length : (int)Math.min(from + partial_length, section_data.length);
					byte[] sliced = new byte[to - from];
					System.arraycopy(section_data, from, sliced, 0, sliced.length);
					section_data = sliced;
					response_name = section + "<" + partial_offset + ">";
				}
				if (body_item.startsWith("RFC822") && body_item.contains("BODY") == false) response_name = body_item;
				item_list.add(response_name + " {" + section_data.length + "}\r\n" + new String(section_data, StandardCharsets.ISO_8859_1));
				if (peek == false && body_item.contains("HEADER") == false) seen_changed = true;
			}

			if (seen_changed && read_only == false && summary.flags().contains("\\Seen") == false) {
				List<String> flags = new ArrayList<String>(summary.flags());
				flags.add("\\Seen");
				mailbox.set_flags(selected_folder, summary.id(), flags);
				mail_list.set(index, new MailSummary(summary.id(), summary.size(), summary.date(), summary.uid(), flags));
				if (want_flags == false) {
					item_list.add(0, "FLAGS (" + String.join(" ", flags) + ")");
				}
			}

			StringBuilder sb = new StringBuilder();
			sb.append("* ").append(index + 1).append(" FETCH (");
			for (int i = 0; i < item_list.size(); i++) {
				if (i > 0) sb.append(" ");
				sb.append(item_list.get(i));
			}
			sb.append(")");
			send_raw(sb.toString() + "\r\n");
		}

		private List<String> extract_body_items(String upper) {
			List<String> list = new ArrayList<String>();
			int pos = 0;
			while (pos < upper.length()) {
				int body_pos = upper.indexOf("BODY", pos);
				int rfc_pos = upper.indexOf("RFC822", pos);
				int start;
				boolean is_body;
				if (body_pos < 0 && rfc_pos < 0) break;
				if (rfc_pos >= 0 && (body_pos < 0 || rfc_pos < body_pos)) {
					start = rfc_pos;
					is_body = false;
				} else {
					start = body_pos;
					is_body = true;
				}
				int end = start + (is_body ? 4 : 6);
				if (is_body && upper.startsWith("BODYSTRUCTURE", start)) {
					pos = end + 9;
					continue;
				}
				if (is_body == false && upper.startsWith("RFC822.SIZE", start)) {
					pos = end + 5;
					continue;
				}
				if (upper.startsWith(".PEEK", end)) end += 5;
				if (upper.startsWith(".TEXT", end)) end += 5;
				if (upper.startsWith(".HEADER", end)) end += 7;
				if (end < upper.length() && upper.charAt(end) == '[') {
					int depth = 0;
					int scan = end;
					while (scan < upper.length()) {
						char c = upper.charAt(scan);
						if (c == '[' || c == '(') depth++;
						if (c == ']' || c == ')') depth--;
						scan++;
						if (depth == 0) break;
					}
					end = scan;
				}
				if (end < upper.length() && upper.charAt(end) == '<') {
					int gt = upper.indexOf('>', end);
					if (gt >= 0) end = gt + 1;
				}
				String item = upper.substring(start, end);
				if (item.equals("BODY")) {
					//BODY単独は構造取得（fetch_one側で処理）
					pos = end;
					continue;
				}
				list.add(item);
				pos = end;
			}
			return list;
		}

		private byte[] section_bytes(byte[] data, String section) {
			int end = MailParse.header_end(data);
			int body_start = end < 0 ? data.length : end + (data[end] == '\r' ? 4 : 2);
			if (section.contains("[HEADER]")) {
				byte[] head = new byte[end < 0 ? data.length : end + (data[end] == '\r' ? 4 : 2)];
				System.arraycopy(data, 0, head, 0, head.length);
				return head;
			}
			if (section.contains("[TEXT]")) {
				byte[] body = new byte[data.length - body_start];
				System.arraycopy(data, body_start, body, 0, body.length);
				return body;
			}
			return data;
		}

		private boolean cmd_store(String tag, String args, boolean uid_mode) throws IOException {
			if (selected_folder == null) {
				no(tag, "no mailbox selected");
				return true;
			}
			if (read_only) {
				no(tag, "mailbox is read-only");
				return true;
			}
			refresh();
			int space = args.indexOf(' ');
			if (space < 0) {
				no(tag, "STORE requires set and flags");
				return true;
			}
			String set_text = args.substring(0, space);
			String rest = args.substring(space + 1).trim();
			String upper = rest.toUpperCase();
			boolean silent = upper.contains(".SILENT");
			int paren = rest.indexOf('(');
			String flag_text = paren >= 0 ? rest.substring(paren + 1, rest.lastIndexOf(')')) : "";
			List<String> flag_list = new ArrayList<String>();
			for (String flag : flag_text.trim().split("\\s+")) {
				if (flag.isEmpty() == false) flag_list.add(normalize_flag(flag));
			}

			for (int index : parse_set(set_text, uid_mode)) {
				MailSummary summary = mail_list.get(index);
				Set<String> flags = new LinkedHashSet<String>(summary.flags());
				if (upper.startsWith("+FLAGS")) flags.addAll(flag_list);
				else if (upper.startsWith("-FLAGS")) flags.removeAll(flag_list);
				else flags = new LinkedHashSet<String>(flag_list);
				List<String> new_flags = new ArrayList<String>(flags);
				mailbox.set_flags(selected_folder, summary.id(), new_flags);
				mail_list.set(index, new MailSummary(summary.id(), summary.size(), summary.date(), summary.uid(), new_flags));
				if (silent == false) {
					StringBuilder sb = new StringBuilder();
					sb.append("* ").append(index + 1).append(" FETCH (FLAGS (").append(String.join(" ", new_flags)).append(")");
					if (uid_mode) sb.append(" UID ").append(summary.uid());
					sb.append(")");
					send_line(sb.toString());
				}
			}
			ok(tag, "STORE completed");
			return true;
		}

		private String normalize_flag(String flag) {
			switch (flag.toLowerCase()) {
				case "\\seen": return "\\Seen";
				case "\\answered": return "\\Answered";
				case "\\flagged": return "\\Flagged";
				case "\\deleted": return "\\Deleted";
				case "\\draft": return "\\Draft";
				default: return flag;
			}
		}

		private boolean cmd_search(String tag, String args, boolean uid_mode) throws IOException {
			if (selected_folder == null) {
				no(tag, "no mailbox selected");
				return true;
			}
			refresh();
			List<Object> token_list = tokenize(args);
			//CHARSET指定は受け付けて読み飛ばす（検索はバイト列の部分一致で行う）
			if (token_list.size() >= 2 && token_list.get(0) instanceof String
				&& ((String)token_list.get(0)).equalsIgnoreCase("CHARSET")) {
				token_list = token_list.subList(2, token_list.size());
			}
			List<String> result_list = new ArrayList<String>();
			for (int i = 0; i < mail_list.size(); i++) {
				SearchCursor cursor = new SearchCursor(token_list);
				if (match_search(cursor, i)) {
					result_list.add(String.valueOf(uid_mode ? mail_list.get(i).uid() : i + 1));
				}
			}
			send_line("* SEARCH" + (result_list.isEmpty() ? "" : " " + String.join(" ", result_list)));
			ok(tag, "SEARCH completed");
			return true;
		}

		private boolean match_search(SearchCursor cursor, int index) {
			boolean result = true;
			while (cursor.has_next()) {
				result = match_search_term(cursor, index) && result;
			}
			return result;
		}

		private boolean match_search_term(SearchCursor cursor, int index) {
			Object token = cursor.next();
			if (token instanceof List) {
				SearchCursor sub = new SearchCursor((List<Object>) token);
				boolean result = true;
				while (sub.has_next()) result = match_search_term(sub, index) && result;
				return result;
			}
			String key = String.valueOf(token).toUpperCase();
			MailSummary summary = mail_list.get(index);
			switch (key) {
				case "ALL": return true;
				case "SEEN": return summary.flags().contains("\\Seen");
				case "UNSEEN": return summary.flags().contains("\\Seen") == false;
				case "DELETED": return summary.flags().contains("\\Deleted");
				case "UNDELETED": return summary.flags().contains("\\Deleted") == false;
				case "FLAGGED": return summary.flags().contains("\\Flagged");
				case "UNFLAGGED": return summary.flags().contains("\\Flagged") == false;
				case "ANSWERED": return summary.flags().contains("\\Answered");
				case "UNANSWERED": return summary.flags().contains("\\Answered") == false;
				case "DRAFT": return summary.flags().contains("\\Draft");
				case "UNDRAFT": return summary.flags().contains("\\Draft") == false;
				case "NEW": return summary.flags().contains("\\Seen") == false;
				case "OLD": return true;
				case "NOT": return match_search_term(cursor, index) == false;
				case "OR": {
					boolean a = match_search_term(cursor, index);
					boolean b = match_search_term(cursor, index);
					return a || b;
				}
				case "FROM": case "TO": case "CC": case "BCC": case "SUBJECT": {
					String value = String.valueOf(cursor.next());
					Map<String, List<String>> map = MailParse.headers(read_mail(summary));
					String header = MailParse.header(map, key.toLowerCase());
					return header != null && header.toLowerCase().contains(value.toLowerCase());
				}
				case "HEADER": {
					String name = String.valueOf(cursor.next());
					String value = String.valueOf(cursor.next());
					Map<String, List<String>> map = MailParse.headers(read_mail(summary));
					String header = MailParse.header(map, name);
					if (value.isEmpty()) return header != null;
					return header != null && header.toLowerCase().contains(value.toLowerCase());
				}
				case "TEXT": case "BODY": {
					String value = String.valueOf(cursor.next());
					String text = new String(read_mail(summary), StandardCharsets.ISO_8859_1);
					return text.toLowerCase().contains(value.toLowerCase());
				}
				case "SINCE": case "BEFORE": case "ON": {
					String value = String.valueOf(cursor.next());
					long target = parse_search_date(value);
					if (target < 0) return false;
					long day_start = start_of_day(summary.date());
					if (key.equals("SINCE")) return day_start >= target;
					if (key.equals("BEFORE")) return day_start < target;
					return day_start == target;
				}
				case "LARGER": {
					long size = Long.parseLong(String.valueOf(cursor.next()));
					return summary.size() > size;
				}
				case "SMALLER": {
					long size = Long.parseLong(String.valueOf(cursor.next()));
					return summary.size() < size;
				}
				case "UID": {
					String set = String.valueOf(cursor.next());
					return parse_set(set, true).contains(index);
				}
				default: {
					//数字のみはシーケンス集合として扱う
					if (key.matches("[0-9:,*]+")) return parse_set(key, false).contains(index);
					return false;
				}
			}
		}

		private long parse_search_date(String value) {
			try {
				SimpleDateFormat format = new SimpleDateFormat("dd-MMM-yyyy", Locale.ENGLISH);
				return start_of_day(format.parse(value).getTime());
			} catch (Exception ex) {
				return -1;
			}
		}

		private long start_of_day(long millis) {
			java.util.Calendar calendar = java.util.Calendar.getInstance();
			calendar.setTimeInMillis(millis);
			calendar.set(java.util.Calendar.HOUR_OF_DAY, 0);
			calendar.set(java.util.Calendar.MINUTE, 0);
			calendar.set(java.util.Calendar.SECOND, 0);
			calendar.set(java.util.Calendar.MILLISECOND, 0);
			return calendar.getTimeInMillis();
		}

		private static class SearchCursor {
			private final List<Object> token_list;
			private int position;

			SearchCursor(List<Object> token_list) {
				this.token_list = token_list;
			}

			boolean has_next() {
				return position < token_list.size();
			}

			Object next() {
				if (position >= token_list.size()) return "";
				return token_list.get(position++);
			}
		}

		private boolean cmd_copy(String tag, String args, boolean uid_mode, boolean move) throws IOException {
			if (selected_folder == null) {
				no(tag, "no mailbox selected");
				return true;
			}
			refresh();
			List<Object> token_list = tokenize(args);
			if (token_list.size() < 2) {
				no(tag, "COPY requires set and mailbox");
				return true;
			}
			String target = resolve_folder(decode_folder_name((String) token_list.get(1)));
			if (target == null) {
				no(tag, "[TRYCREATE] target mailbox does not exist");
				return true;
			}
			List<Integer> index_list = parse_set((String) token_list.get(0), uid_mode);
			List<String> source_uid_list = new ArrayList<String>();
			List<String> target_uid_list = new ArrayList<String>();
			for (int index : index_list) {
				MailSummary summary = mail_list.get(index);
				String new_id = mailbox.append_mail(target, read_mail(summary), summary.flags());
				if (new_id == null) {
					no(tag, "COPY failed");
					return true;
				}
				source_uid_list.add(String.valueOf(summary.uid()));
				for (MailSummary target_summary : mailbox.mail_list(target)) {
					if (target_summary.id().equals(new_id)) target_uid_list.add(String.valueOf(target_summary.uid()));
				}
			}
			String code = move ? "MOVE" : "COPY";
			if (move) {
				//移動元は\Deletedを付けてEXPUNGEする
				for (int index : index_list) {
					MailSummary summary = mail_list.get(index);
					List<String> flags = new ArrayList<String>(summary.flags());
					if (flags.contains("\\Deleted") == false) flags.add("\\Deleted");
					mailbox.set_flags(selected_folder, summary.id(), flags);
					mail_list.set(index, new MailSummary(summary.id(), summary.size(), summary.date(), summary.uid(), flags));
				}
				expunge(true);
			}
			send_line(tag + " OK [COPYUID " + mailbox.uid_validity(target) + " " + String.join(",", source_uid_list) + " " + String.join(",", target_uid_list) + "] " + code + " completed");
			return true;
		}

		private boolean cmd_uid(String tag, String args) throws IOException {
			int space = args.indexOf(' ');
			String sub = (space < 0 ? args : args.substring(0, space)).toUpperCase();
			String sub_args = space < 0 ? "" : args.substring(space + 1);
			switch (sub) {
				case "FETCH": return cmd_fetch(tag, sub_args, true);
				case "STORE": return cmd_store(tag, sub_args, true);
				case "SEARCH": return cmd_search(tag, sub_args, true);
				case "COPY": return cmd_copy(tag, sub_args, true, false);
				case "MOVE": return cmd_copy(tag, sub_args, true, true);
				case "EXPUNGE": {
					if (selected_folder == null || read_only) {
						no(tag, "EXPUNGE not allowed");
						return true;
					}
					refresh();
					Set<Integer> index_set = new HashSet<Integer>(parse_set(sub_args.trim(), true));
					expunge_filtered(index_set);
					ok(tag, "EXPUNGE completed");
					return true;
				}
				default: {
					bad(tag, "unknown UID command " + sub);
					return true;
				}
			}
		}

		private boolean cmd_idle(String tag) throws IOException {
			if (selected_folder == null) {
				no(tag, "no mailbox selected");
				return true;
			}
			send_line("+ idling");
			int known_count = mail_list.size();
			sock.setSoTimeout(5000);
			try {
				while (true) {
					try {
						String line = read_line();
						if (line == null) return false;
						if (line.trim().equalsIgnoreCase("DONE")) break;
					} catch (java.net.SocketTimeoutException ex) {
						refresh();
						if (mail_list.size() != known_count) {
							known_count = mail_list.size();
							send_line("* " + known_count + " EXISTS");
						}
					}
				}
			} finally {
				sock.setSoTimeout(30 * 60 * 1000);
			}
			ok(tag, "IDLE terminated");
			return true;
		}

		private void expunge(boolean notify) throws IOException {
			expunge_filtered(null, notify);
		}

		private void expunge_filtered(Set<Integer> index_set) throws IOException {
			expunge_filtered(index_set, true);
		}

		private void expunge_filtered(Set<Integer> index_set, boolean notify) throws IOException {
			refresh();
			List<Integer> delete_index_list = new ArrayList<Integer>();
			for (int i = 0; i < mail_list.size(); i++) {
				if (mail_list.get(i).flags().contains("\\Deleted") == false) continue;
				if (index_set != null && index_set.contains(i) == false) continue;
				delete_index_list.add(i);
			}
			//後ろから消して番号のずれを避ける（通知はその都度の番号で出す）
			for (int k = delete_index_list.size() - 1; k >= 0; k--) {
				int index = delete_index_list.get(k);
				mailbox.delete_mail(selected_folder, mail_list.get(index).id());
				if (notify) send_line("* " + (index + 1) + " EXPUNGE");
			}
			refresh();
		}

		private void refresh() {
			if (selected_folder == null) return;
			mail_list = mailbox.mail_list(selected_folder);
		}

		private String resolve_folder(String folder) {
			if (folder == null) return null;
			for (String actual : mailbox.folder_list()) {
				if (actual.equalsIgnoreCase(folder)) return actual;
			}
			return null;
		}

		private String folder_arg(String args) throws IOException {
			List<Object> token_list = tokenize(args);
			if (token_list.isEmpty()) return null;
			return decode_folder_name((String) token_list.get(0));
		}

		//フォルダ名は線上でmodified UTF-7（RFC3501）。内部では実名で持ち、入出力で変換する
		private static String decode_folder_name(String name) {
			if (name == null) return null;
			StringBuilder sb = new StringBuilder();
			int i = 0;
			while (i < name.length()) {
				char c = name.charAt(i);
				if (c != '&') {
					sb.append(c);
					i++;
					continue;
				}
				int end = name.indexOf('-', i + 1);
				if (end < 0) {
					sb.append(name.substring(i));
					break;
				}
				String shift = name.substring(i + 1, end);
				if (shift.isEmpty()) {
					sb.append('&');
				} else {
					String base64 = shift.replace(',', '/');
					while (base64.length() % 4 != 0) base64 += "=";
					try {
						byte[] bytes = Base64.getDecoder().decode(base64);
						sb.append(new String(bytes, StandardCharsets.UTF_16BE));
					} catch (IllegalArgumentException ex) {
						//壊れたシフトはそのまま残す
						sb.append(name, i, end + 1);
					}
				}
				i = end + 1;
			}
			return sb.toString();
		}

		private static String encode_folder_name(String name) {
			StringBuilder sb = new StringBuilder();
			StringBuilder shift = new StringBuilder();
			for (int i = 0; i < name.length(); i++) {
				char c = name.charAt(i);
				if (c >= 0x20 && c <= 0x7e && c != '&') {
					flush_shift(sb, shift);
					sb.append(c);
				} else if (c == '&') {
					flush_shift(sb, shift);
					sb.append("&-");
				} else {
					shift.append(c);
				}
			}
			flush_shift(sb, shift);
			return sb.toString();
		}

		private static void flush_shift(StringBuilder sb, StringBuilder shift) {
			if (shift.length() == 0) return;
			byte[] bytes = shift.toString().getBytes(StandardCharsets.UTF_16BE);
			String base64 = Base64.getEncoder().encodeToString(bytes).replace('/', ',').replace("=", "");
			sb.append('&').append(base64).append('-');
			shift.setLength(0);
		}

		private List<Integer> parse_set(String set_text, boolean uid_mode) {
			List<Integer> index_list = new ArrayList<Integer>();
			for (String part : set_text.split(",")) {
				part = part.trim();
				if (part.isEmpty()) continue;
				String[] range = part.split(":", 2);
				long from = set_value(range[0], uid_mode);
				long to = range.length > 1 ? set_value(range[1], uid_mode) : from;
				if (from > to) {
					long swap = from;
					from = to;
					to = swap;
				}
				for (int i = 0; i < mail_list.size(); i++) {
					long value = uid_mode ? mail_list.get(i).uid() : i + 1;
					if (value >= from && value <= to && index_list.contains(i) == false) index_list.add(i);
				}
			}
			return index_list;
		}

		private long set_value(String text, boolean uid_mode) {
			if (text.equals("*")) {
				if (mail_list.isEmpty()) return 0;
				return uid_mode ? mail_list.get(mail_list.size() - 1).uid() : mail_list.size();
			}
			try {
				return Long.parseLong(text);
			} catch (NumberFormatException ex) {
				return -1;
			}
		}

		private byte[] read_mail(MailSummary summary) {
			try {
				InputStream mail_in = mailbox.open_mail(selected_folder, summary.id());
				if (mail_in == null) return new byte[0];
				byte[] data = mail_in.readAllBytes();
				mail_in.close();
				return data;
			} catch (IOException ex) {
				return new byte[0];
			}
		}

		private String internal_date(long millis) {
			SimpleDateFormat format = new SimpleDateFormat("dd-MMM-yyyy HH:mm:ss Z", Locale.ENGLISH);
			format.setTimeZone(TimeZone.getTimeZone("Asia/Tokyo"));
			return format.format(new Date(millis));
		}

		/**
		 * 引数をトークン化する。文字列・引用文字列・リテラル(byte[])・括弧リスト(List)を返す。
		 * リテラルは{nn}の継続として読み取る（{nn+}は継続応答なし）。
		 */
		private List<Object> tokenize(String args) throws IOException {
			List<Object> token_list = new ArrayList<Object>();
			StringBuilder current = new StringBuilder();
			boolean in_quote = false;
			List<Object> stack = token_list;
			List<List<Object>> stack_list = new ArrayList<List<Object>>();
			String text = args;
			int i = 0;
			while (true) {
				while (i < text.length()) {
					char c = text.charAt(i);
					if (in_quote) {
						if (c == '\\' && i + 1 < text.length()) {
							current.append(text.charAt(i + 1));
							i += 2;
							continue;
						}
						if (c == '"') {
							in_quote = false;
							i++;
							continue;
						}
						current.append(c);
						i++;
						continue;
					}
					if (c == '"') {
						in_quote = true;
						i++;
						continue;
					}
					if (c == '(') {
						flush_token(stack, current);
						List<Object> child = new ArrayList<Object>();
						stack.add(child);
						stack_list.add(stack);
						stack = child;
						i++;
						continue;
					}
					if (c == ')') {
						flush_token(stack, current);
						if (stack_list.isEmpty() == false) stack = stack_list.remove(stack_list.size() - 1);
						i++;
						continue;
					}
					if (c == ' ' || c == '\t') {
						flush_token(stack, current);
						i++;
						continue;
					}
					current.append(c);
					i++;
				}
				//行末のリテラル指定 {nn} / {nn+} を処理する
				String pending = current.toString();
				java.util.regex.Matcher matcher = java.util.regex.Pattern.compile("\\{(\\d+)(\\+)?\\}$").matcher(pending);
				if (matcher.find()) {
					int length = Integer.parseInt(matcher.group(1));
					boolean plus = matcher.group(2) != null;
					current.setLength(0);
					if (plus == false) send_line("+ Ready for literal data");
					byte[] literal = read_exact(length);
					stack.add(literal);
					text = read_line();
					if (text == null) break;
					i = 0;
					continue;
				}
				flush_token(stack, current);
				break;
			}
			return token_list;
		}

		private void flush_token(List<Object> stack, StringBuilder current) {
			if (current.length() > 0) {
				stack.add(current.toString());
				current.setLength(0);
			}
		}

		private String read_line() throws IOException {
			ByteArrayOutputStream buffer = new ByteArrayOutputStream();
			int b;
			while ((b = in.read()) >= 0) {
				if (b == '\n') break;
				if (b != '\r') buffer.write(b);
				if (buffer.size() > 8192) break;
			}
			if (b < 0 && buffer.size() == 0) return null;
			return buffer.toString(StandardCharsets.ISO_8859_1);
		}

		private byte[] read_exact(int length) throws IOException {
			byte[] data = new byte[length];
			int offset = 0;
			while (offset < length) {
				int read = in.read(data, offset, length - offset);
				if (read < 0) break;
				offset += read;
			}
			return data;
		}

		private void send_line(String line) throws IOException {
			out.write((line + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
			out.flush();
		}

		private void send_raw(String text) throws IOException {
			out.write(text.getBytes(StandardCharsets.ISO_8859_1));
			out.flush();
		}

		private void ok(String tag, String text) throws IOException {
			send_line(tag + " OK " + text);
		}

		private void no(String tag, String text) throws IOException {
			send_line(tag + " NO " + text);
		}

		private void bad(String tag, String text) throws IOException {
			send_line(tag + " BAD " + text);
		}
	}
}
