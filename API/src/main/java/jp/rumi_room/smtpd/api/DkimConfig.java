package jp.rumi_room.smtpd.api;

/**
 * DKIM署名の設定（CoreのConfig.iniの[DKIM_<domain>]から渡る）
 * key_pathは作業ディレクトリからの相対パス（絶対パスも可）
 */
public record DkimConfig(String domain, String selector, String key_path) {
}
