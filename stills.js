// Подбор разных кадров из фильма. TMDB часто отдаёт один и тот же кадр несколько раз с разным увеличением.
// Каждый кадр превращается в серую миниатюру, и два кадра считаются одним и тем же, если один из них похож на
// увеличенную (обрезанную) часть другого. Так находятся повторы с любым увеличением и небольшим смещением.
const TW = 64, TH = 36, CW = 32, CH = 18;

export function stillSignature(img) {
  const t = new Float32Array(TW * TH), bw = img.width / TW, bh = img.height / TH;
  for (let ty = 0; ty < TH; ty++) {
    for (let tx = 0; tx < TW; tx++) {
      let s = 0;
      for (let sy = 0; sy < 3; sy++) {
        for (let sx = 0; sx < 3; sx++) {
          const x = Math.min(img.width - 1, Math.floor((tx + (sx + 0.5) / 3) * bw)), y = Math.min(img.height - 1, Math.floor((ty + (sy + 0.5) / 3) * bh));
          const i = (y * img.width + x) * 4;
          s += 0.299 * img.data[i] + 0.587 * img.data[i + 1] + 0.114 * img.data[i + 2];
        }
      }
      t[ty * TW + tx] = s / 9;
    }
  }
  return t;
}
function sample(t, u, v) {
  const x = Math.min(TW - 1.001, Math.max(0, u * TW - 0.5)), y = Math.min(TH - 1.001, Math.max(0, v * TH - 0.5));
  const x0 = Math.floor(x), y0 = Math.floor(y), fx = x - x0, fy = y - y0, i = y0 * TW + x0;
  return (t[i] * (1 - fx) + t[i + 1] * fx) * (1 - fy) + (t[i + TW] * (1 - fx) + t[i + TW + 1] * fx) * fy;
}
function patch(t, k, cx, cy) {
  const out = new Float32Array(CW * CH), half = 0.5 / k;
  const x0 = Math.min(1 - 2 * half, Math.max(0, cx - half)), y0 = Math.min(1 - 2 * half, Math.max(0, cy - half));
  for (let gy = 0; gy < CH; gy++) for (let gx = 0; gx < CW; gx++) out[gy * CW + gx] = sample(t, x0 + (gx + 0.5) / CW * 2 * half, y0 + (gy + 0.5) / CH * 2 * half);
  return out;
}
function corr(a, b) {
  let ma = 0, mb = 0;
  for (let i = 0; i < a.length; i++) { ma += a[i]; mb += b[i]; }
  ma /= a.length; mb /= b.length;
  let sab = 0, saa = 0, sbb = 0;
  for (let i = 0; i < a.length; i++) { const x = a[i] - ma, y = b[i] - mb; sab += x * y; saa += x * x; sbb += y * y; }
  return saa < 1e-6 || sbb < 1e-6 ? 0 : sab / Math.sqrt(saa * sbb);
}
const KS = [1, 1.15, 1.3, 1.5, 1.75, 2, 2.5];
function best(base, other) {
  const full = patch(other, 1, 0.5, 0.5);
  let r = -1;
  for (const k of KS) {
    const half = 0.5 / k, pos = k === 1 ? [0.5] : [0, 1, 2, 3, 4].map(i => half + (1 - 2 * half) * i / 4);   // возможные центры увеличенной области
    for (const cx of pos) for (const cy of pos) r = Math.max(r, corr(patch(base, k, cx, cy), full));
  }
  return r;
}
// Насколько два кадра похожи как один и тот же кадр (1 = совпадают)
export const sameShot = (a, b) => Math.max(best(a, b), best(b, a));

// sigs: подписи кадров в порядке убывания качества (null, если кадр не удалось разобрать). Возвращает индексы выбранных кадров.
export function pickDistinct(sigs, want = 8, thr = 0.9) {
  const sel = [];
  for (let i = 0; i < sigs.length && sel.length < want; i++) {
    if (!sigs[i]) { sel.push(i); continue; }
    if (!sel.some(j => sigs[j] && sameShot(sigs[i], sigs[j]) >= thr)) sel.push(i);
  }
  return sel;
}
