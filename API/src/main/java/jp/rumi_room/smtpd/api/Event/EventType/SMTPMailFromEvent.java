package jp.rumi_room.smtpd.api.Event.EventType;

/**
 * MAIL FROMを受け取ったイベント。
 * deny()を呼ぶと550で拒否される（SPFチェック等に使う）。
 * mail_fromが空文字列の場合はバウンス（<>）で、その場合はhelo_domainを見ること。
 */
public class SMTPMailFromEvent {
	public final String session_id;
	public final String mail_from;
	public final String helo_domain;
	public final String remote_ip;

	private boolean denied;
	private String deny_reason;
	private boolean temp_failed;
	private String tempfail_reason;

	public SMTPMailFromEvent(String session_id, String mail_from, String helo_domain, String remote_ip) {
		this.session_id = session_id;
		this.mail_from = mail_from;
		this.helo_domain = helo_domain;
		this.remote_ip = remote_ip;
	}

	/**
	 * このMAIL FROMを拒否する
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
	 * このMAIL FROMを一時失敗にする（451。判定できなかった場合に使う）
	 */
	public void tempfail() {
		tempfail("Temporary failure, try again later");
	}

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
}
