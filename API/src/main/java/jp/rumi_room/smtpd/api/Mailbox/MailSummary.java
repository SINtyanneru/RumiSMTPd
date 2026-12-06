package jp.rumi_room.smtpd.api.Mailbox;

import java.util.List;

/**
 * メール1件の概要。
 * dateは受信時刻（エポックミリ秒）、uidはフォルダ内で不変の番号、flagsは\Seen等のフラグ。
 */
public record MailSummary(
	String id,
	long size,
	long date,
	long uid,
	List<String> flags
) {}
