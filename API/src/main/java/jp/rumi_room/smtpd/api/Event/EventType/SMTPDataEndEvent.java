package jp.rumi_room.smtpd.api.Event.EventType;

import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * DATAを受け取り終わったイベント（配送の直前）。
 * deny()を呼ぶと550で拒否され、メールは配送されない（DMARCのreject等に使う）。
 * tempfail()を呼ぶと451で一時失敗になり、メールは配送されず送信側の再送に委ねられる（DNSエラー等、判定できなかった場合に使う）。
 * replace_data()で本文を差し替えられる（Authentication-Resultsの挿入等）。
 * set_folder()で配送先フォルダを指定できる（DMARCのquarantine等。既定はINBOX）。
 * session_idは接続ごとに一意で、on_mail_from等と突き合わせるためのもの。
 */
public class SMTPDataEndEvent {
	public final String session_id;
	public final String mail_from;
	public final List<String> rcpt_list;
	public final String remote_ip;

	private byte[] data;
	private boolean denied;
	private String deny_reason;
	private boolean temp_failed;
	private String tempfail_reason;
	private String folder;

	public SMTPDataEndEvent(String session_id, String mail_from, List<String> rcpt_list, String remote_ip, byte[] data) {
		this.session_id = session_id;
		this.mail_from = mail_from;
		this.rcpt_list = rcpt_list;
		this.remote_ip = remote_ip;
		this.data = data;
		this.folder = "INBOX";
	}

	public byte[] data() {
		return data;
	}

	/**
	 * ヘッダーを名前で引く（大文字小文字は区別しない）。無ければnull。
	 * 折り返されたヘッダーは1行に繋いで返す。
	 */
	/**
	 * ヘッダーを名前で全部引く（同名ヘッダーの個数確認用。Fromの重複検出など）
	 */
	public java.util.List<String> header_list(String name) {
		java.util.List<String> out = new java.util.ArrayList<String>();
		String text = new String(data, StandardCharsets.ISO_8859_1);
		int end = text.indexOf("\r\n\r\n");
		if (end < 0) end = text.length();
		String[] line_list = text.substring(0, end).split("\r\n");
		String current_name = null;
		StringBuilder current_value = null;
		for (String line : line_list) {
			if (line.startsWith(" ") || line.startsWith("\t")) {
				if (current_value != null) current_value.append(" ").append(line.trim());
				continue;
			}
			if (current_name != null && current_name.equalsIgnoreCase(name)) {
				out.add(current_value.toString().trim());
			}
			int colon = line.indexOf(':');
			if (colon < 0) {
				current_name = null;
				current_value = null;
				continue;
			}
			current_name = line.substring(0, colon);
			current_value = new StringBuilder(line.substring(colon + 1).trim());
		}
		if (current_name != null && current_name.equalsIgnoreCase(name)) {
			out.add(current_value.toString().trim());
		}
		return out;
	}

	public String header(String name) {
		String text = new String(data, StandardCharsets.ISO_8859_1);
		int end = text.indexOf("\r\n\r\n");
		if (end < 0) end = text.length();
		String[] line_list = text.substring(0, end).split("\r\n");
		String current_name = null;
		StringBuilder current_value = null;
		for (String line : line_list) {
			if (line.startsWith(" ") || line.startsWith("\t")) {
				if (current_value != null) current_value.append(" ").append(line.trim());
				continue;
			}
			if (current_name != null && current_name.equalsIgnoreCase(name)) {
				return current_value.toString().trim();
			}
			int colon = line.indexOf(':');
			if (colon < 0) {
				current_name = null;
				current_value = null;
				continue;
			}
			current_name = line.substring(0, colon);
			current_value = new StringBuilder(line.substring(colon + 1).trim());
		}
		if (current_name != null && current_name.equalsIgnoreCase(name)) {
			return current_value.toString().trim();
		}
		return null;
	}

	/**
	 * このメールを拒否する
	 */
	public void deny() {
		deny("Message rejected");
	}

	/**
	 * 理由付きで拒否する（理由は550の応答文になる）
	 */
	public void deny(String reason) {
		denied = true;
		deny_reason = reason;
	}

	public boolean is_denied() {
		return denied;
	}

	public String deny_reason() {
		return deny_reason;
	}

	/**
	 * このメールを一時失敗にする（451。配送されず、送信側が再送する）
	 */
	public void tempfail() {
		tempfail("Temporary failure, try again later");
	}

	/**
	 * 理由付きで一時失敗にする（理由は451の応答文になる）
	 */
	public void tempfail(String reason) {
		temp_failed = true;
		tempfail_reason = reason;
	}

	public boolean is_temp_failed() {
		return temp_failed;
	}

	public String tempfail_reason() {
		return tempfail_reason;
	}

	/**
	 * 配送される本文を差し替える
	 */
	public void replace_data(byte[] new_data) {
		if (new_data == null) throw new IllegalArgumentException("replace_data: null");
		data = new_data;
	}

	/**
	 * 配送先フォルダを指定する（既定はINBOX）
	 */
	public void set_folder(String folder) {
		if (folder == null || folder.isEmpty()) throw new IllegalArgumentException("set_folder: empty");
		this.folder = folder;
	}

	public String folder() {
		return folder;
	}
}
