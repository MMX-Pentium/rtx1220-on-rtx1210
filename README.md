# rtx1220-on-rtx1210

Yamaha RTX1220 ファームウェア（Rev.15.04.08）を Yamaha RTX1210 実機で外部メモリ起動するための `KADE` パッケージ生成スクリプトです。

## 概要

公式の `rtx1220.bin`（`LIBR` コンテナ）から以下のみを行い、8 MiB 未満の `KADE` コンテナを生成します。

1. **BootROM `flromtable` スロット番号変換（13 命令）**  
   RTX1220 と RTX1210 BootROM の間でずれているフラッシュ API ジャンプテーブル（`0x00014000..0x00014B00`）のスロット番号を RTX1210 BootROM 向けに変換します。
2. **外部メモリ起動コンテナ配置アドレス修正（3 命令）**  
   外部メモリ起動時のコンテナ配置先 `0x0F400000` を RTX1210 の配置先 `0x0F800000` に修正します（`USBHOST` 照合および Web/Icon プール読込み）。
3. **`zopfli` 再圧縮 & `KADE` 再パック**  
   `main` を `zopfli` で再圧縮して 8 MiB 未満に収め、ヘッダーおよび外側・内側 `KADENZ` HMAC-MD5 を再計算して整合性を自動検証します。

## 必要環境

- Python 3.10+
- `zopfli`（必須）
- `capstone`（任意：パッチ前後の逆アセンブル表示用）

```bash
pip install zopfli capstone
```

## 使い方

1. Yamaha 公式サイトから RTX1220 ファームウェア（Rev.15.04.08）の `rtx1220.bin` を用意します。
2. 変換を実行します（再圧縮に約 1 分かかります）。

```bash
python3 build_rtx1220_for_rtx1210.py --input rtx1220.bin --output rtx1220_on_rtx1210.bin
```

3. 生成された `rtx1220_on_rtx1210.bin` を FAT32 フォーマット済み USB メモリのルートにコピーし、RTX1210 へ接続して外部メモリ起動を設定します。

```text
administrator
external-memory exec filename usb1:rtx1220_on_rtx1210.bin
save
restart
```

元に戻す場合は USB メモリを抜いて再起動するか、`no external-memory exec filename` + `save` + `restart` を実行してください。

## 注意事項

- 本リポジトリにファームウェアバイナリ本体は含まれません。
- 内蔵フラッシュ（BootROM / `exec0`）への書き込みは行わず、外部メモリ起動での利用を前提としています。
- 内蔵フラッシュへの書き込みは可能ですが、必ずどちらかのexecに RTX1210 ファームウェアを残した状態で書き込んでください。
- RTX1210 の ISDN（BRI）ポートは RTX1220 ファームウェアではサポートされません。
- 利用は自己責任で行ってください。

## License

MIT License. See [LICENSE](LICENSE).
