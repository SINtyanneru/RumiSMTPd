package jp.rumi_room.smtpd.api.Mailbox;

/**
 * メール1件の概要。
 * dateは受信時刻（エポックミリ秒）。
 */
public record MailSummary(
	String id,
	long size,
	long date
) {}
