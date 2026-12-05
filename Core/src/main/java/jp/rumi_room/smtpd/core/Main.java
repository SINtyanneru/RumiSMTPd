package jp.rumi_room.smtpd.core;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.jar.Attributes;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

import jp.rumi_room.smtpd.api.PluginEntryPoint;
import su.rumishistem.rumi_java_logger.RumiJavaLogger;
import su.rumishistem.rumi_java_logger.SeverityLevel;

public class Main {
	public static RumiJavaLogger logger;

	public static void main(String[] args) {
		logger = new RumiJavaLogger();

		try {
			logger.hijack_std(SeverityLevel.Debug);
		} catch (Exception ex) {
			ex.printStackTrace();
			System.exit(1);
		}

		try {
			load_plugin();
		} catch (IOException ex) {
			ex.printStackTrace();
			logger.print(SeverityLevel.Error, "プラグイン読み込みエラー");
		}


	}

	/**
	 * プラグインディレクトリを走査してプラグインを読み込む
	 */
	private static void load_plugin() throws IOException {
		Path plugin_dir = Path.of("plugin");
		DirectoryStream<Path> stream = Files.newDirectoryStream(plugin_dir);

		try {
			//全ディレクトリ走査
			for (Path path : stream) {
				//jarファイルを見つけてくる
				Optional<Path> jar_path = get_any_jar(path);
				if (jar_path.isEmpty()) continue;

				//メインクラス名を見つけてくる
				Optional<String> main_class_name = Optional.empty();
				JarFile jar = new JarFile(jar_path.get().toFile());
				try {
					Manifest manifest = jar.getManifest();
					main_class_name = Optional.ofNullable(manifest.getMainAttributes().getValue(Attributes.Name.MAIN_CLASS));
				} finally {
					jar.close();
				}

				if (main_class_name.isEmpty()) continue;

				//jarを読み込んでメインクラスを実行
				URLClassLoader loader = new URLClassLoader(new URL[] { jar_path.get().toFile().toURI().toURL() }, Main.class.getClass().getClassLoader());
				try {
					Object main_class_obj = loader.loadClass(main_class_name.get()).getDeclaredConstructor().newInstance();
					if ((main_class_obj instanceof PluginEntryPoint) == false) {
						logger.print(SeverityLevel.Error, "ﾌﾟﾗｸﾞｲﾝの読み込みに失敗: " + jar_path.get());
						logger.print(SeverityLevel.Error, "ﾒｲﾝｸﾗｽがPluginEntryPointではありません。");
						continue;
					}

					//プラグイン起動
					PluginEntryPoint entry = (PluginEntryPoint) main_class_obj;
					entry.start();

					logger.print(SeverityLevel.Ok, "ﾌﾟﾗｸﾞｲﾝを読み込みました: " + jar_path.get());

					Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
						@Override
						public void run() {
							entry.exit();

							try {
								loader.close();
							} catch (IOException ex) {
								//まあ無視でいいだろう(た、たぶん)
							}
						}
					}));
				} catch (Exception ex) {
					logger.print(SeverityLevel.Error, "ﾌﾟﾗｸﾞｲﾝの読み込みに失敗: " + jar_path.get());
				}
			}
		} finally {
			stream.close();
		}
	}

	/**
	 * ディレクトリ内のjarファイルを取得する
	 */
	private static Optional<Path> get_any_jar(Path dir) throws IOException {
		Path jar_path = null;
		DirectoryStream<Path> stream = Files.newDirectoryStream(dir, "*.jar");
		try {
			for (Path path : stream) {
				jar_path = path;
				break;
			}
		} finally {
			stream.close();
		}

		return Optional.ofNullable(jar_path);
	}
}
