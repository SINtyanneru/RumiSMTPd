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
		for (String address : address_list) {
			sb.append(address_structure(address));
		}
		sb.append(")");
		return sb.toString();
	}

	private static List<String> split_addresses(String value) {
		List<String> list = new ArrayList<String>();
		StringBuilder current = new StringBuilder();
		boolean in_quote = false;
		int depth = 0;
		for (int i = 0; i < value.length(); i++) {
			char c = value.charAt(i);
			if (c == '"') in_quote = in_quote == false;
			if (c == '<') depth++;
			if (c == '>') depth--;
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
}
