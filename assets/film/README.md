# The film

[parda.mp4](parda.mp4) (32 seconds, with sound) shows what parda does. [parda.webp](parda.webp) is the same without sound, for the front page, and [poster.webp](poster.webp) is one of its frames.

It is a program: [parda.blood](parda.blood), written in [Blood](https://github.com/anomalyco/blood) with its film studio [Bloodshot](https://github.com/anomalyco/bloodshot). Every object, light, spark, camera move and note comes from that one file; nothing was filmed, drawn or recorded. The pictures are path traced, with real motion blur.

## Render it

You need Blood 0.0.23 and Bloodshot at commit `2ceb1b1`.

```sh
cd bloodshot
git apply path/to/parda/assets/film/bloodshot-linux.patch   # Linux only: larger cloth, and cloth under a moving camera
cp path/to/parda/assets/film/parda.blood src/examples/flagship/
./scripts/bloodshot build parda
PARDA_FILM=path/to/parda/assets/film ./target/parda --size 960x540 --scale 1 --fps 24 --render parda.mp4
```

It writes the soundtrack to `parda.wav` in the same folder first. Set `BLOODSHOT_SPP=4` for a quick, grainy version, and see one frame with `--stills DIR --at 13440ms`.

[shapes.txt](shapes.txt) holds the outlines of letters and icons; [shapes.py](shapes.py) makes it.

## Credits

- Letters: [Inter](https://rsms.me/inter/) and [JetBrains Mono](https://www.jetbrains.com/lp/mono/), SIL Open Font License.
- Icons: [Phosphor](https://phosphoricons.com), MIT. Logos from [Simple Icons](https://simpleicons.org), CC0; they are trademarks of their owners, who have no part in this project. ChatGPT is written out because that set has no logo for it.
- The people and numbers are invented.
