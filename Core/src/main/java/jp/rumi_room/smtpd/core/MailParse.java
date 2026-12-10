package jp.rumi_room.smtpd.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * メールのヘッダー解析（POP3/IMAP共用）。
 */
public class MailParse {
	/**
	 * ヘッダー部と本文部の境界（CRLFCRLFの位置）。無ければ-1。
	 */
	public static int header_end(byte[] data) {
		for (int i = 0; i + 3 < data.length; i++) {
			if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n') return i;
		}
		for (int i = 0; i + 1 < data.length; i++) {
			if (data[i] == '\n' && data[i + 1] == '\n') return i;
		}
		return -1;
	}

	/**
	 * ヘッダー部を名前（小文字）→値リストで返す。折り返しは展開する。
	 */
	public static Map<String, List<String>> headers(byte[] data) {
		Map<String, List<String>> map = new LinkedHashMap<String, List<String>>();
		int end = header_end(data);
		String head = new String(data, 0, end < 0 ? data.length : end, StandardCharsets.ISO_8859_1);
		String[] line_list = head.replace("\r\n", "\n").split("\n", -1);
		String current_name = null;
		for (String line : line_list) {
			if (line.startsWith(" ") || line.startsWith("\t")) {
				if (current_name != null) {
					List<String> value_list = map.get(current_name);
					int last = value_list.size() - 1;
					value_list.set(last, value_list.get(last) + " " + line.trim());
				}
				continue;
			}
			int colon = line.indexOf(':');
			if (colon <= 0) {
				current_name = null;
				continue;
			}
			current_name = line.substring(0, colon).trim().toLowerCase();
			map.computeIfAbsent(current_name, key -> new ArrayList<String>()).add(line.substring(colon + 1).trim());
		}
		return map;
	}

	public static String header(Map<String, List<String>> map, String name) {
		List<String> value_list = map.get(name.toLowerCase());
		if (value_list == null || value_list.isEmpty()) return null;
		return value_list.get(0);
	}

	/**
	 * IMAP ENVELOPE文字列を作る（date subject from sender reply-to to cc bcc in-reply-to message-id）
	 */
	public static String envelope(byte[] data) {
		Map<String, List<String>> map = headers(data);
		StringBuilder sb = new StringBuilder();
		sb.append("(");
		sb.append(nstring(header(map, "date"))).append(" ");
		sb.append(nstring(header(map, "subject"))).append(" ");
		sb.append(address_list(header(map, "from"))).append(" ");
		String sender = header(map, "sender");
		sb.append(address_list(sender == null ? header(map, "from") : sender)).append(" ");
		String reply_to = header(map, "reply-to");
		sb.append(address_list(reply_to == null ? header(map, "from") : reply_to)).append(" ");
		sb.append(address_list(header(map, "to"))).append(" ");
		sb.append(address_list(header(map, "cc"))).append(" ");
		sb.append(address_list(header(map, "bcc"))).append(" ");
		sb.append(nstring(header(map, "in-reply-to"))).append(" ");
		sb.append(nstring(header(map, "message-id")));
		sb.append(")");
		return sb.toString();
	}

	/**
	 * アドレス列をIMAPのアドレス構造リストにする（無ければNIL）
	 */
	public static String address_list(String value) {
		if (value == null || value.isBlank()) return "NIL";
		List<String> address_list = split_addresses(value);
		if (address_list.isEmpty()) return "NIL";
		StringBuilder sb = new StringBuilder();
		sb.append("(");
		boolean in_group = false;
		for (String address : address_list) {
			String piece = address.trim();
			if (in_group == false) {
				int colon = group_colon(piece);
				if (colon >= 0) {
					//グループアドレス（例: undisclosed-recipients:;）は開始・終了マーカーで表す
					String label = piece.substring(0, colon).trim();
					if (label.startsWith("\"") && label.endsWith("\"") && label.length() >= 2) {
						label = label.substring(1, label.length() - 1);
					}
					sb.append("(NIL NIL ").append(nstring(label)).append(" NIL)");
					in_group = true;
					piece = piece.substring(colon + 1).trim();
				}
			}
			if (in_group) {
				if (piece.endsWith(";")) {
					piece = piece.substring(0, piece.length() - 1).trim();
					if (piece.isEmpty() == false) sb.append(address_structure(piece));
					sb.append("(NIL NIL NIL NIL)");
					in_group = false;
				} else if (piece.isEmpty() == false) {
					sb.append(address_structure(piece));
				}
				continue;
			}
			sb.append(address_structure(piece));
		}
		if (in_group) sb.append("(NIL NIL NIL NIL)");
		sb.append(")");
		return sb.toString();
	}

	//グループアドレスのラベル終端（引用の外にあり、@より前にあるコロン）の位置。無ければ-1
	private static int group_colon(String piece) {
		boolean in_quote = false;
		for (int i = 0; i < piece.length(); i++) {
			char c = piece.charAt(i);
			if (c == '"') in_quote = in_quote == false;
			if (in_quote) continue;
			if (c == '@' || c == '<') return -1;
			if (c == ':') return i;
		}
		return -1;
	}

	private static List<String> split_addresses(String value) {
		List<String> list = new ArrayList<String>();
		StringBuilder current = new StringBuilder();
		boolean in_quote = false;
		int depth = 0;
		for (int i = 0; i < value.length(); i++) {
			char c = value.charAt(i);
			if (c == '"') in_quote = in_quote == false;
			if (in_quote == false && c == '<') depth++;
			if (in_quote == false && c == '>') depth--;
			if (c == ',' && in_quote == false && depth == 0) {
				list.add(current.toString().trim());
				current.setLength(0);
				continue;
			}
			current.append(c);
		}
		if (current.toString().isBlank() == false) list.add(current.toString().trim());
		return list;
	}

	private static String address_structure(String address) {
		String name = null;
		String addr = address;
		int lt = address.indexOf('<');
		int gt = address.indexOf('>');
		if (lt >= 0 && gt > lt) {
			name = address.substring(0, lt).trim();
			if (name.startsWith("\"") && name.endsWith("\"") && name.length() >= 2) {
				name = name.substring(1, name.length() - 1);
			}
			if (name.isEmpty()) name = null;
			addr = address.substring(lt + 1, gt).trim();
		} else {
			//コメント（括弧）を落とす
			int paren = addr.indexOf('(');
			if (paren >= 0) addr = addr.substring(0, paren).trim();
			int space = addr.lastIndexOf(' ');
			if (space >= 0) addr = addr.substring(space + 1);
		}
		String mailbox = addr;
		String host = null;
		int at = addr.lastIndexOf('@');
		if (at >= 0) {
			mailbox = addr.substring(0, at);
			host = addr.substring(at + 1);
		}
		return "(" + nstring(name) + " NIL " + nstring(mailbox) + " " + nstring(host) + ")";
	}

	public static String nstring(String value) {
		if (value == null) return "NIL";
		return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
	}

	/**
	 * ヘッダー値のencoded-word（RFC2047）を復号する。復号できない部分はそのまま残す。
	 */
	public static String decode_encoded_word(String value) {
		if (value == null) return null;
		StringBuilder sb = new StringBuilder();
		int i = 0;
		boolean last_encoded = false;
		while (i < value.length()) {
			int start = value.indexOf("=?", i);
			if (start < 0) {
				sb.append(value.substring(i));
				break;
			}
			int q1 = value.indexOf('?', start + 2);
			int q2 = q1 < 0 ? -1 : value.indexOf('?', q1 + 1);
			int end = q2 < 0 ? -1 : value.indexOf("?=", q2 + 1);
			if (q1 < 0 || q2 < 0 || end < 0) {
				sb.append(value.substring(i));
				break;
			}
			String between = value.substring(i, start);
			//encoded-word同士の間の空白は読み飛ばす（RFC2047）
			if (last_encoded == false || between.isBlank() == false) sb.append(between);
			String charset_name = value.substring(start + 2, q1);
			String encoding = value.substring(q1 + 1, q2);
			String text = value.substring(q2 + 1, end);
			String decoded = decode_encoded_text(charset_name, encoding, text);
			if (decoded == null) {
				sb.append(value, start, end + 2);
				last_encoded = false;
			} else {
				sb.append(decoded);
				last_encoded = true;
			}
			i = end + 2;
		}
		return sb.toString();
	}

	private static String decode_encoded_text(String charset_name, String encoding, String text) {
		try {
			java.nio.charset.Charset charset;
			try {
				charset = java.nio.charset.Charset.forName(charset_name);
			} catch (Exception ex) {
				charset = StandardCharsets.UTF_8;
			}
			byte[] bytes;
			if (encoding.equalsIgnoreCase("B")) {
				bytes = java.util.Base64.getDecoder().decode(text);
			} else if (encoding.equalsIgnoreCase("Q")) {
				java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
				for (int i = 0; i < text.length(); i++) {
					char c = text.charAt(i);
					if (c == '_') {
						buffer.write(' ');
					} else if (c == '=' && i + 2 < text.length()) {
						buffer.write(Integer.parseInt(text.substring(i + 1, i + 3), 16));
						i += 2;
					} else {
						buffer.write(c);
					}
				}
				bytes = buffer.toByteArray();
			} else {
				return null;
			}
			return new String(bytes, charset);
		} catch (Exception ex) {
			return null;
		}
	}

	//===== MIME解析（IMAP BODYSTRUCTURE / BODY[part]用） =====

	private static class Part {
		String type = "text";
		String subtype = "plain";
		LinkedHashMap<String, String> param_map = new LinkedHashMap<String, String>();
		String id;
		String description;
		String encoding = "7BIT";
		String disposition;
		LinkedHashMap<String, String> disposition_param_map = new LinkedHashMap<String, String>();
		String language;
		String location;
		int header_start;
		int header_length;
		int body_start;
		int body_end;
		List<Part> child_list = new ArrayList<Part>();
		Part embedded;
	}

	private static Part parse_part(byte[] data, int start, int end) {
		Part part = new Part();
		part.header_start = start;
		int he = -1;
		int sep = 0;
		for (int i = start; i + 3 < end; i++) {
			if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n') { he = i; sep = 4; break; }
		}
		if (he < 0) {
			for (int i = start; i + 1 < end; i++) {
				if (data[i] == '\n' && data[i + 1] == '\n') { he = i; sep = 2; break; }
			}
		}
		if (he < 0) {
			part.header_length = end - start;
			part.body_start = end;
			part.body_end = end;
		} else {
			part.header_length = he + sep - start;
			part.body_start = he + sep;
			part.body_end = end;
		}

		byte[] head_bytes = new byte[part.header_length];
		System.arraycopy(data, start, head_bytes, 0, part.header_length);
		Map<String, List<String>> map = headers(head_bytes);

		String content_type = header(map, "content-type");
		if (content_type != null) {
			String[] piece_list = split_semicolon(content_type);
			String main = piece_list[0].trim().toLowerCase();
			int slash = main.indexOf('/');
			if (slash > 0) {
				part.type = main.substring(0, slash).trim();
				part.subtype = main.substring(slash + 1).trim();
			}
			for (int i = 1; i < piece_list.length; i++) {
				int eq = piece_list[i].indexOf('=');
				if (eq > 0) {
					part.param_map.put(piece_list[i].substring(0, eq).trim().toLowerCase(), unquote(piece_list[i].substring(eq + 1).trim()));
				}
			}
		}
		part.id = header(map, "content-id");
		part.description = header(map, "content-description");
		String enc = header(map, "content-transfer-encoding");
		if (enc != null) part.encoding = enc.trim().toUpperCase();
		part.language = header(map, "content-language");
		part.location = header(map, "content-location");
		String disp = header(map, "content-disposition");
		if (disp != null) {
			String[] piece_list = split_semicolon(disp);
			part.disposition = piece_list[0].trim().toLowerCase();
			for (int i = 1; i < piece_list.length; i++) {
				int eq = piece_list[i].indexOf('=');
				if (eq > 0) {
					part.disposition_param_map.put(piece_list[i].substring(0, eq).trim().toLowerCase(), unquote(piece_list[i].substring(eq + 1).trim()));
				}
			}
		}

		if (part.type.equals("multipart")) {
			String boundary = part.param_map.get("boundary");
			if (boundary != null) {
				part.child_list = split_multipart(data, part.body_start, part.body_end, boundary);
			}
		} else if (part.type.equals("message") && part.subtype.equals("rfc822")) {
			part.embedded = parse_part(data, part.body_start, part.body_end);
		}
		return part;
	}

	private static String[] split_semicolon(String text) {
		List<String> list = new ArrayList<String>();
		StringBuilder current = new StringBuilder();
		boolean quoted = false;
		for (int i = 0; i < text.length(); i++) {
			char c = text.charAt(i);
			if (c == '"') quoted = quoted == false;
			if (c == ';' && quoted == false) {
				list.add(current.toString());
				current.setLength(0);
			} else {
				current.append(c);
			}
		}
		list.add(current.toString());
		return list.toArray(new String[0]);
	}

	private static String unquote(String text) {
		if (text.length() >= 2 && text.startsWith("\"") && text.endsWith("\"")) {
			return text.substring(1, text.length() - 1).replace("\\\"", "\"").replace("\\\\", "\\");
		}
		return text;
	}

	private static List<Part> split_multipart(byte[] data, int start, int end, String boundary) {
		List<Part> list = new ArrayList<Part>();
		byte[] marker = ("--" + boundary).getBytes(StandardCharsets.ISO_8859_1);
		List<Integer> boundary_pos_list = new ArrayList<Integer>();
		List<Integer> boundary_end_list = new ArrayList<Integer>();
		boolean last = false;
		int pos = start;
		while (pos < end) {
			int line_end = pos;
			while (line_end < end && data[line_end] != '\n') line_end++;
			int content_end = line_end;
			if (content_end > pos && data[content_end - 1] == '\r') content_end--;
			if (content_end - pos >= marker.length) {
				boolean match = true;
				for (int i = 0; i < marker.length; i++) {
					if (data[pos + i] != marker[i]) { match = false; break; }
				}
				if (match) {
					int after = pos + marker.length;
					boolean is_last = after + 1 < content_end && data[after] == '-' && data[after + 1] == '-';
					boundary_pos_list.add(pos);
					boundary_end_list.add(line_end < end ? line_end + 1 : end);
					if (is_last) { last = true; break; }
				}
			}
			pos = line_end < end ? line_end + 1 : end;
		}
		for (int i = 0; i + 1 < boundary_pos_list.size(); i++) {
			int part_start = boundary_end_list.get(i);
			int part_end = boundary_pos_list.get(i + 1);
			//境界直前の改行は境界のものなので除く
			if (part_end > part_start && data[part_end - 1] == '\n') part_end--;
			if (part_end > part_start && data[part_end - 1] == '\r') part_end--;
			list.add(parse_part(data, part_start, part_end));
		}
		return list;
	}

	private static String param_text(Map<String, String> param_map) {
		if (param_map.isEmpty()) return "NIL";
		StringBuilder sb = new StringBuilder("(");
		boolean first = true;
		for (Map.Entry<String, String> entry : param_map.entrySet()) {
			if (first == false) sb.append(" ");
			first = false;
			sb.append(nstring(entry.getKey())).append(" ").append(nstring(entry.getValue()));
		}
		return sb.append(")").toString();
	}

	private static int count_lines(byte[] data, int start, int end) {
		int lines = 0;
		for (int i = start; i < end; i++) {
			if (data[i] == '\n') lines++;
		}
		if (end > start && data[end - 1] != '\n') lines++;
		return lines;
	}

	private static String structure_of(byte[] data, Part part, boolean extended) {
		StringBuilder sb = new StringBuilder("(");
		if (part.type.equals("multipart")) {
			for (Part child : part.child_list) {
				sb.append(structure_of(data, child, extended));
			}
			sb.append(" ").append(nstring(part.subtype.toUpperCase()));
			sb.append(" ").append(param_text(part.param_map));
			if (extended) {
				sb.append(" ").append(disposition_text(part));
				sb.append(" ").append(nstring(part.language));
				sb.append(" ").append(nstring(part.location));
			}
			return sb.append(")").toString();
		}
		sb.append(nstring(part.type.toUpperCase())).append(" ");
		sb.append(nstring(part.subtype.toUpperCase())).append(" ");
		sb.append(param_text(part.param_map)).append(" ");
		sb.append(nstring(part.id)).append(" ");
		sb.append(nstring(part.description)).append(" ");
		sb.append(nstring(part.encoding)).append(" ");
		sb.append(part.body_end - part.body_start);
		if (part.type.equals("text")) {
			sb.append(" ").append(count_lines(data, part.body_start, part.body_end));
		}
		if (part.type.equals("message") && part.subtype.equals("rfc822") && part.embedded != null) {
			byte[] embedded_bytes = new byte[part.body_end - part.body_start];
			System.arraycopy(data, part.body_start, embedded_bytes, 0, embedded_bytes.length);
			sb.append(" ").append(envelope(embedded_bytes));
			sb.append(" ").append(structure_of(data, part.embedded, extended));
			sb.append(" ").append(count_lines(data, part.body_start, part.body_end));
		}
		if (extended) {
			sb.append(" NIL");
			sb.append(" ").append(disposition_text(part));
			sb.append(" ").append(nstring(part.language));
			sb.append(" ").append(nstring(part.location));
		}
		return sb.append(")").toString();
	}

	private static String disposition_text(Part part) {
		if (part.disposition == null) return "NIL";
		return "(" + nstring(part.disposition.toUpperCase()) + " " + param_text(part.disposition_param_map) + ")";
	}

	/**
	 * IMAP BODYSTRUCTURE（extended=true）/ BODY（false）文字列を作る
	 */
	public static String bodystructure(byte[] data, boolean extended) {
		return structure_of(data, parse_part(data, 0, data.length), extended);
	}

	/**
	 * BODY[spec]の中身を取り出す。specは[]の中（空・HEADER・TEXT・MIME・1・2.1.HEADER・HEADER.FIELDS (...)等）
	 */
	public static byte[] section(byte[] data, String spec) {
		Part root = parse_part(data, 0, data.length);
		String rest = spec.trim();
		if (rest.equals("")) return data;

		//パート番号をたどる
		Part current = root;
		boolean embedded_message = false;
		while (rest.length() > 0 && Character.isDigit(rest.charAt(0))) {
			int dot = rest.indexOf('.');
			String number_text = dot < 0 ? rest : rest.substring(0, dot);
			int number;
			try {
				number = Integer.parseInt(number_text);
			} catch (NumberFormatException ex) {
				return new byte[0];
			}
			rest = dot < 0 ? "" : rest.substring(dot + 1);
			if (current.type.equals("multipart")) {
				if (number < 1 || number > current.child_list.size()) return new byte[0];
				current = current.child_list.get(number - 1);
				embedded_message = false;
			} else if (current.embedded != null) {
				//message/rfc822の中へ入り、番号は内側メッセージのパート番号として扱う
				Part inner = current.embedded;
				if (inner.type.equals("multipart")) {
					if (number < 1 || number > inner.child_list.size()) return new byte[0];
					current = inner.child_list.get(number - 1);
				} else {
					if (number != 1) return new byte[0];
					current = inner;
				}
				embedded_message = true;
			} else {
				//単独パートでは1が本文。1.MIMEはMIMEヘッダー、1.HEADER等は後段で処理する
				if (number != 1) return new byte[0];
				if (rest.equals("MIME")) return slice(data, current.header_start, current.header_start + current.header_length);
				if (rest.equals("")) return slice(data, current.body_start, current.body_end);
				break;
			}
			if (rest.equals("") || rest.equals("MIME")) {
				//パート番号だけならパート本文（MIMEヘッダーは含まない）。MIMEならMIMEヘッダーのみ
				if (rest.equals("MIME")) return slice(data, current.header_start, current.header_start + current.header_length);
				return slice(data, current.body_start, current.body_end);
			}
			if (current.embedded != null && (rest.startsWith("HEADER") || rest.equals("TEXT"))) {
				embedded_message = true;
				break;
			}
			if (rest.startsWith("HEADER") || rest.equals("TEXT")) break;
		}

		if (rest.equals("")) {
			return slice(data, current.body_start, current.body_end);
		}
		if (rest.equals("TEXT")) {
			Part target = embedded_message && current.embedded != null ? current.embedded : current;
			return slice(data, target.body_start, target.body_end);
		}
		if (rest.equals("MIME")) {
			return slice(data, current.header_start, current.header_start + current.header_length);
		}
		if (rest.startsWith("HEADER")) {
			Part target = embedded_message && current.embedded != null ? current.embedded : current;
			byte[] head = slice(data, target.header_start, target.header_start + target.header_length);
			if (rest.equals("HEADER")) return head;
			boolean not_mode = rest.startsWith("HEADER.FIELDS.NOT");
			int open = rest.indexOf('(');
			int close = rest.lastIndexOf(')');
			if (open < 0 || close < open) return head;
			String[] field_list = rest.substring(open + 1, close).trim().split("\\s+");
			return filter_header_fields(head, field_list, not_mode);
		}
		return slice(data, current.body_start, current.body_end);
	}

	private static byte[] slice(byte[] data, int start, int end) {
		byte[] out = new byte[Math.max(0, end - start)];
		System.arraycopy(data, start, out, 0, out.length);
		return out;
	}

	private static byte[] filter_header_fields(byte[] head, String[] field_list, boolean not_mode) {
		List<String> wanted = new ArrayList<String>();
		for (String field : field_list) wanted.add(field.toLowerCase());
		String text = new String(head, StandardCharsets.ISO_8859_1);
		String[] line_list = text.replace("\r\n", "\n").split("\n", -1);
		StringBuilder sb = new StringBuilder();
		boolean keep = false;
		for (String line : line_list) {
			if (line.equals("")) continue;
			if (line.startsWith(" ") || line.startsWith("\t")) {
				if (keep) sb.append(line).append("\r\n");
				continue;
			}
			int colon = line.indexOf(':');
			String name = colon > 0 ? line.substring(0, colon).trim().toLowerCase() : "";
			boolean listed = wanted.contains(name);
			keep = not_mode ? listed == false : listed;
			if (keep) sb.append(line).append("\r\n");
		}
		sb.append("\r\n");
		return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
	}
}
