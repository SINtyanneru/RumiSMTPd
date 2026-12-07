package jp.rumi_room.smtpd.api;

/**
 * 送信メールへの署名（DKIM等）を担うプラグインの口。
 * 署名対象でないメールはdataをそのまま返すこと。
 */
public interface MailSigner {
	byte[] sign(String from, byte[] data);
}
