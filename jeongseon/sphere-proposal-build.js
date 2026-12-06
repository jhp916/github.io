const pptxgen = require('pptxgenjs');
const { applyTheme } = require('/root/.claude/skills/synced/e79f05a6-2e23-4484-8578-f5618c03e4c9_678d0117-0ad7-43fb-b51b-b712364b20c8/pptx/scripts/apply_theme.js');
const D = '/tmp/claude-0/s/057631615529/scratchpad/sph/deck/';
const V = '/tmp/claude-0/s/057631615529/scratchpad/sph/vframes/';
const OUT = '/home/user/github.io/jeongseon/sphere-proposal.pptx';

const THEME = {
  name: 'Ink and Hanji', headFontFace: 'Malgun Gothic', bodyFontFace: 'Malgun Gothic',
  colors: { dk1: '1B1815', lt1: 'FFFFFF', dk2: '2B2724', lt2: 'F2F1EE', accent1: 'B8322A', accent2: '9A6B1F',
    accent3: '5E6B73', accent4: 'C9B48A', accent5: '3D4A3F', accent6: '8C8782', hlink: '9A6B1F', folHlink: '5E6B73' }
};
const INK = '151311', MUTE = '6E6962', GOLD = '9A6B1F', SAND = 'C9B48A', RED = 'B8322A', TINT = 'F2F1EE';

(async () => {
  const pres = new pptxgen();
  pres.layout = 'LAYOUT_WIDE';
  pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
  pres.title = '[대외비] 겸재 정선 × Sphere 외장 LED 콘텐츠 제안';
  pres.subject = 'Sphere exterior LED content proposal';
  const C = pres.SchemeColor;

  const conf = (dark) => ({ text: { text: '대외비 · CONFIDENTIAL', options: { x: 0.6, y: 7.0, w: 3.2, h: 0.3, fontSize: 9, bold: true, color: C.accent1, charSpacing: 2, margin: 0 } } });
  const foot = (dark) => ({ text: { text: '겸재 정선 × Sphere 외장 LED 콘텐츠 제안', options: { x: 3.8, y: 7.0, w: 5.8, h: 0.3, fontSize: 9, color: dark ? C.accent4 : C.accent6, align: 'center', margin: 0 } } });

  pres.defineSlideMaster({
    title: 'COVER', background: { color: INK },
    objects: [{ placeholder: { options: { name: 'title', type: 'title', x: 0.8, y: 2.35, w: 4.8, h: 1.9, fontSize: 38, bold: true, color: C.background1, valign: 'bottom', align: 'left', margin: 0 }, text: '' } },
      { placeholder: { options: { name: 'body', type: 'body', x: 0.8, y: 4.4, w: 4.8, h: 1.1, fontSize: 16, color: C.accent4, valign: 'top', align: 'left', margin: 0 }, text: '' } },
      { text: { text: '대외비 · CONFIDENTIAL', options: { x: 0.8, y: 0.6, w: 3.5, h: 0.35, fontSize: 11, bold: true, color: C.accent1, charSpacing: 3, margin: 0 } } }]
  });
  pres.defineSlideMaster({
    title: 'CONTENT', background: { color: 'FFFFFF' },
    objects: [{ placeholder: { options: { name: 'title', type: 'title', x: 0.6, y: 0.35, w: 12.1, h: 0.85, fontSize: 28, bold: true, color: C.text1, valign: 'middle', align: 'left', margin: 0 }, text: '' } },
      conf(false), foot(false)],
    slideNumber: { x: 12.2, y: 7.0, w: 0.5, h: 0.3, fontSize: 9, color: C.accent6, align: 'right' }
  });
  pres.defineSlideMaster({
    title: 'DARK', background: { color: INK },
    objects: [{ placeholder: { options: { name: 'title', type: 'title', x: 0.6, y: 0.35, w: 12.1, h: 0.85, fontSize: 28, bold: true, color: C.background1, valign: 'middle', align: 'left', margin: 0 }, text: '' } },
      conf(true), foot(true)],
    slideNumber: { x: 12.2, y: 7.0, w: 0.5, h: 0.3, fontSize: 9, color: C.accent4, align: 'right' }
  });

  const T = (s, text, o) => s.addText(text, Object.assign({ isTextBox: true, margin: 0, fontSize: 14, color: C.text1, valign: 'top' }, o));
  const card = (s, x, y, w, h, fill, name) => s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, rectRadius: 0.08, fill: { color: fill }, line: { color: fill }, objectName: name });
  const seal = (s, x, y, n, sz = 0.42) => { s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w: sz, h: sz, rectRadius: 0.05, fill: { color: C.accent1 }, line: { color: C.accent1 }, objectName: 'seal ' + n });
    T(s, String(n), { x, y, w: sz, h: sz, fontSize: 14, bold: true, color: C.background1, align: 'center', valign: 'middle' }); };

  // 1 Cover
  pres.addSection({ title: '제안' });
  let s = pres.addSlide({ masterName: 'COVER', sectionTitle: '제안' });
  s.addImage({ path: D + 'hero2_crop.jpg', x: 5.6, y: 0, w: 7.733, h: 7.5, objectName: 'hero image' });
  s.addText('겸재 정선,\n구(球) 위의 진경', { placeholder: 'title' });
  s.addText('라스베이거스 Sphere 외장 LED 콘텐츠 제안\n진경산수 4작품 · 2분 프로그램', { placeholder: 'body' });
  T(s, '2026.12 · 제안용 프리비즈 포함', { x: 0.8, y: 6.6, w: 5, h: 0.35, fontSize: 12, color: C.accent6 });
  s.addNotes('300년 전 정선이 직접 보고 그린 조선의 산천을, 세계에서 가장 큰 구형 LED 위에 다시 살아나게 하자는 제안입니다.');

  // 2 Summary
  s = pres.addSlide({ masterName: 'CONTENT', sectionTitle: '제안' });
  s.addText('300년 전 진경산수를 세계 최대 구형 LED 위에 살려냅니다', { placeholder: 'title' });
  const stats = [['4', '작품', '인왕제색도 · 금강전도 · 박연폭포 · 통천문암도'], ['2분', '프로그램', '작품당 30초, 같은 구조로 반복'], ['5곳', '관람 지점 검증', '대로·육교·호텔·광장·항공 프리비즈']];
  stats.forEach(([n, l, d], i) => {
    const y = 1.55 + i * 1.75;
    card(s, 0.6, y, 5.4, 1.5, TINT, 'stat card ' + (i + 1));
    T(s, n, { x: 0.9, y: y + 0.2, w: 1.9, h: 1.1, fontSize: 48, bold: true, color: C.accent1, valign: 'middle' });
    T(s, l, { x: 2.9, y: y + 0.3, w: 2.9, h: 0.45, fontSize: 18, bold: true });
    T(s, d, { x: 2.9, y: y + 0.8, w: 2.9, h: 0.55, fontSize: 12, color: C.accent6 });
  });
  const pts = [['콘셉트', '구 전체를 한 장의 한지로 — 한지는 켜진 빛, 먹은 꺼진 빛'], ['살아 있는 그림', '원작이 점점 커지며 숨 쉬고, 비·운무·폭포·파도·새가 움직입니다'], ['읽히는 설계', '800m 밖에서도 3초 안에 산수화로 읽히도록 크기·움직임을 검증했습니다'], ['끝은 의미로', '한자·한글·영문으로 제목과 뜻을 전하고 낙관으로 맺습니다']];
  pts.forEach(([h, d], i) => {
    const y = 1.55 + i * 1.3;
    seal(s, 6.6, y + 0.05, i + 1);
    T(s, h, { x: 7.25, y, w: 5.4, h: 0.45, fontSize: 18, bold: true });
    T(s, d, { x: 7.25, y: y + 0.48, w: 5.4, h: 0.7, fontSize: 14, color: C.text2 });
  });

  // 3 Why Jeong Seon
  pres.addSection({ title: '콘셉트' });
  s = pres.addSlide({ masterName: 'CONTENT', sectionTitle: '콘셉트' });
  s.addText('왜 정선인가 — 실제 산천을 보고 그린 한국의 풍경', { placeholder: 'title' });
  const why = [['진경산수(眞景山水)', '중국 그림을 따라 그리던 시대에, 정선은 조선의 산과 물을 직접 보고 그렸습니다.'], ['먹과 한지의 그림', '흑백의 대비가 강해 야간의 거대한 LED에서 형태가 또렷하게 읽힙니다.'], ['한국의 정서', '비 갠 산, 운무, 폭포, 파도 — 세계 관객이 처음 만나는 한국의 풍경입니다.']];
  why.forEach(([h, d], i) => {
    const y = 1.6 + i * 1.65;
    T(s, h, { x: 0.6, y, w: 5.6, h: 0.5, fontSize: 20, bold: true, color: C.accent2 });
    T(s, d, { x: 0.6, y: y + 0.55, w: 5.6, h: 0.9, fontSize: 15, color: C.text2 });
  });
  const orig = [['o0.jpg', '인왕제색도', 960 / 557], ['o1.jpg', '금강전도', 649 / 900], ['o2.jpg', '박연폭포', 372 / 900], ['o3.jpg', '통천문암도', 366 / 900]];
  // right: inwang wide on top, three tall below
  s.addImage({ path: D + 'o0.jpg', x: 6.8, y: 1.45, w: 5.9, h: 5.9 / (960 / 557), objectName: '원작 인왕제색도', altText: '인왕제색도 원작' });
  T(s, '인왕제색도', { x: 6.8, y: 1.45 + 3.42 + 0.05, w: 2.5, h: 0.3, fontSize: 10, color: C.accent6 });
  const tallH = 2.05; let tx = 6.8;
  [['o1.jpg', '금강전도', 649 / 900], ['o2.jpg', '박연폭포', 372 / 900], ['o3.jpg', '통천문암도', 366 / 900]].forEach(([f, n, a]) => {
    const w = tallH * a; s.addImage({ path: D + f, x: tx, y: 4.92, w, h: tallH - 0.25, sizing: { type: 'cover', w, h: tallH - 0.25 }, objectName: '원작 ' + n, altText: n + ' 원작' });
    T(s, n, { x: tx, y: 4.92 + tallH - 0.2, w: 1.6, h: 0.25, fontSize: 10, color: C.accent6 }); tx += w + 0.25;
  });
  T(s, '원작 이미지: 위키미디어 공개본 · 송출본은 소장처 고해상도 촬영본 사용', { x: 0.6, y: 6.45, w: 5.6, h: 0.3, fontSize: 10, color: C.accent6 });

  // 4 Canvas
  s = pres.addSlide({ masterName: 'CONTENT', sectionTitle: '콘셉트' });
  s.addText('스피어 외장은 수백 m 밖에서 보는 구형 캔버스입니다', { placeholder: 'title' });
  [['112m', '높이'], ['157m', '지름'], ['약 120만', 'LED 퍽 (간격 약 20cm)'], ['약 54,000㎡', 'LED 면적']].forEach(([n, l], i) => {
    const x = 0.6 + i * 3.08;
    card(s, x, 1.5, 2.85, 1.7, TINT, 'spec ' + l);
    T(s, n, { x: x + 0.25, y: 1.65, w: 2.4, h: 0.85, fontSize: 24, bold: true, color: C.accent1, valign: 'middle' });
    T(s, l, { x: x + 0.25, y: 2.55, w: 2.4, h: 0.45, fontSize: 14, color: C.text2 });
  });
  T(s, '공개 자료 기준 근사치 · 송출 해상도·코덱은 Sphere 기술팀 확인 필요', { x: 0.6, y: 3.3, w: 8, h: 0.3, fontSize: 10, color: C.accent6 });
  [['큰 형태와 움직임', '가는 필선 대신 덩어리·명암·움직임으로 정선을 보여줍니다. 선은 최소 퍽 3~4개 폭.'], ['정면은 3곳', '어느 방향에서 봐도 그림이 보이도록 120° 간격으로 원작을 반복 배치합니다.'], ['1분각 가독성', '800m 대로에서 퍽 간격 약 1′ — 격자 없이 매끈한 화면으로 보입니다.']].forEach(([h, d], i) => {
    const x = 0.6 + i * 4.1;
    seal(s, x, 4.05, i + 1, 0.42);
    T(s, h, { x: x + 0.6, y: 4.05, w: 3.3, h: 0.45, fontSize: 18, bold: true });
    T(s, d, { x, y: 4.7, w: 3.8, h: 1.5, fontSize: 14, color: C.text2 });
  });

  // 5 30s structure
  s = pres.addSlide({ masterName: 'CONTENT', sectionTitle: '콘셉트' });
  s.addText('모든 작품은 같은 30초 구조로 살아납니다', { placeholder: 'title' });
  const segs = [[0, 3, '암전', INK, 'FFFFFF'], [3, 6, '점등', 'E8DFC9', '1B1815'], [6, 21, '드러남 · 움직임', SAND, '1B1815'], [21, 26, '빛 쓸기', 'E0C27F', '1B1815'], [26, 29, '제목 · 의미 · 낙관', RED, 'FFFFFF'], [29, 30, '', INK, 'FFFFFF']];
  const X0 = 0.6, WT = 12.1, sc = WT / 30;
  segs.forEach(([a, b, l, fill, fc], i) => {
    s.addShape(pres.shapes.RECTANGLE, { x: X0 + a * sc, y: 1.7, w: (b - a) * sc, h: 0.85, fill: { color: fill }, line: { color: 'FFFFFF', width: 1 }, objectName: 'seg ' + i });
    if (l) T(s, l, { x: X0 + a * sc, y: 1.7, w: (b - a) * sc, h: 0.85, fontSize: 13, bold: true, color: fc, align: 'center', valign: 'middle' });
  });
  [0, 3, 6, 9, 21, 26, 30].forEach(v => T(s, v + 's', { x: X0 + v * sc - 0.3, y: 2.6, w: 0.6, h: 0.3, fontSize: 10, color: C.accent6, align: 'center' }));
  s.addShape(pres.shapes.RECTANGLE, { x: X0 + 8 * sc, y: 3.05, w: 18 * sc, h: 0.32, fill: { color: GOLD, transparency: 70 }, line: { color: GOLD, transparency: 100 }, objectName: 'growth band' });
  T(s, '8–26s  그림이 점점 커지며 살아남', { x: X0 + 8 * sc + 0.1, y: 3.05, w: 7, h: 0.32, fontSize: 12, bold: true, color: C.accent2, valign: 'middle' });
  [['그림 속 움직임', '소나무 흔들림, 운무 흐름, 구름 상승, 폭포·물결, 파도와 흰 물마루'], ['구 위의 객체', '새 떼, 학, 돛단배와 갈매기가 구 전체를 돌며 모든 관람 지점을 지나갑니다'], ['공통 연출', '먼 산 능선이 정면 사이를 잇고, 구름이 구를 한 바퀴 휘감습니다']].forEach(([h, d], i) => {
    const x = 0.6 + i * 4.1;
    card(s, x, 3.85, 3.85, 2.75, TINT, 'motion card ' + (i + 1));
    T(s, h, { x: x + 0.3, y: 4.1, w: 3.3, h: 0.45, fontSize: 18, bold: true, color: C.accent2 });
    T(s, d, { x: x + 0.3, y: 4.7, w: 3.3, h: 1.7, fontSize: 14, color: C.text2 });
  });

  // 6-9 works
  pres.addSection({ title: '작품별 연출' });
  const W = [
    { img: 'inwang_near.jpg', o: 'o0.jpg', oa: 960 / 557, n: '인왕제색도', h: '仁王霽色圖', m: '1751 · 국립중앙박물관', t: '비가 그치고, 안개가 걷히며 인왕산이 드러납니다', b: ['빗줄기가 구를 타고 내린 뒤 안개가 위에서부터 걷힘', '소나무가 바람에 흔들리고 운무가 그림 속을 흐름', '갠 하늘로 새 떼가 소용돌이치며 날아감'], ko: '비 갠 뒤, 다시 살아나는 인왕산의 기운', en: 'Mount Inwang, revived after the rain' },
    { img: 'hero2.jpg', o: 'o1.jpg', oa: 649 / 900, n: '금강전도', h: '金剛全圖', m: '1734 · 리움미술관', t: '먹 한 방울이 번지며 일만이천 봉이 드러납니다', b: ['꼭대기에 떨어진 먹 한 방울이 구 전체로 번짐', '봉우리 사이로 구름이 피어오르고 빛이 봉우리를 훑음', '학 다섯 마리가 봉우리 위를 활공'], ko: '금강산 일만이천 봉을 한 폭에 담은 그림', en: 'All of Mount Geumgang in a single view' },
    { img: 'bakyeon_near.jpg', o: 'o2.jpg', oa: 372 / 900, n: '박연폭포', h: '朴淵瀑布', m: '개인 소장', t: '물줄기가 먼저 떨어지고, 물보라를 따라 절벽이 드러납니다', b: ['폭포 물줄기가 먼저 빛나며 흘러내림', '소(沼)에 물결이 번지고 물보라가 피어오름', '절벽 위 나무가 흔들리고 새 떼가 지나감'], ko: '먹으로 붙잡은 박연폭포의 우렁찬 물소리', en: 'The roar of Bakyeon Falls, held in ink' },
    { img: 'tongcheon_near.jpg', o: 'o3.jpg', oa: 366 / 900, n: '통천문암도', h: '通川門巖圖', m: '간송미술관', t: '파도가 밀려오며 문바위를 드러냅니다', b: ['파도가 일렁이고 흰 물마루가 해안으로 밀려옴', '돛단배 두 척이 파도를 타고 지나감', '갈매기 떼가 급강하하며 날아감'], ko: '통천 바닷가 문바위에 부서지는 파도', en: 'Waves breaking at the Gate Rocks of Tongcheon' },
  ];
  W.forEach((w, i) => {
    s = pres.addSlide({ masterName: 'DARK', sectionTitle: '작품별 연출' });
    s.addText([{ text: w.n + '  ', options: {} }, { text: w.h, options: { color: SAND, fontSize: 22, bold: false } }], { placeholder: 'title' });
    s.addImage({ path: D + w.img, x: 0.6, y: 1.4, w: 7.9, h: 4.44, objectName: w.n + ' 프리비즈', altText: w.n + ' 프리비즈 장면' });
    T(s, '프리비즈 장면 · 보행 육교 약 200m', { x: 0.6, y: 5.92, w: 5, h: 0.3, fontSize: 10, color: C.accent6 });
    T(s, w.t, { x: 8.9, y: 1.4, w: 3.85, h: 1.0, fontSize: 18, bold: true, color: C.background1 });
    T(s, w.b.map((x, k) => ({ text: x, options: { bullet: true, breakLine: k < w.b.length - 1 } })), { x: 8.9, y: 2.55, w: 3.85, h: 2.1, fontSize: 14, color: 'E6E1D6', paraSpaceAfter: 6 });
    card(s, 8.9, 4.85, 3.85, 1.4, '2A2622', w.n + ' meaning');
    T(s, w.ko, { x: 9.1, y: 4.97, w: 3.5, h: 0.65, fontSize: 14, bold: true, color: C.background1 });
    T(s, w.en, { x: 9.1, y: 5.62, w: 3.5, h: 0.5, fontSize: 12, italic: true, color: SAND });
    const oh = 0.58, ow = Math.min(1.9, oh * w.oa);
    s.addImage({ path: D + w.o, x: 0.6, y: 6.3, w: ow, h: oh, sizing: { type: 'cover', w: ow, h: oh }, objectName: w.n + ' 원작 썸네일', altText: w.n + ' 원작' });
    T(s, '원작 · ' + w.m, { x: 0.6 + ow + 0.15, y: 6.42, w: 4, h: 0.35, fontSize: 11, color: C.accent4 });
  });

  // 10 viewpoints
  pres.addSection({ title: '검증' });
  s = pres.addSlide({ masterName: 'CONTENT', sectionTitle: '검증' });
  s.addText('관람 지점 5곳에서 모두 매끈하게, 크게 읽힙니다', { placeholder: 'title' });
  const hdr = ['관람 지점', '거리', '구 시야각', '퍽 간격', '판정'].map(t => ({ text: t, options: { bold: true, color: 'FFFFFF', fill: { color: INK } } }));
  const rows = [['원거리 대로', '약 800m', '11.3°', '0.95′', '격자 안 보임'], ['항공 촬영', '약 760m', '11.9°', '1.0′', '격자 안 보임'], ['고층 호텔 객실', '약 500m', '18.0°', '1.6′', '가까이 보면 보임'], ['보행 육교', '약 200m', '45.8°', '5.6′', '격자 보임 · 몰입형'], ['인접 광장', '약 115m', '82.3°', '16.9′', '격자 보임 · 압도형']];
  s.addTable([hdr, ...rows.map((r, i) => r.map((c, k) => ({ text: c, options: { color: k === 4 ? (i < 2 ? '2E7D4F' : i < 3 ? GOLD : RED) : '1B1815', bold: k === 0 || k === 4, fill: { color: i % 2 ? 'FFFFFF' : TINT } } })))],
    { x: 0.6, y: 1.5, w: 7.2, colW: [1.6, 1.2, 1.1, 1.0, 2.3], fontSize: 14, rowH: 0.55, border: { type: 'solid', pt: 0.5, color: 'E2DED6' }, valign: 'middle', margin: [0, 0.1, 0, 0.1] });
  T(s, '판정 기준: 시력 1분각(1′). 퍽 간격이 1′보다 작으면 격자 없이 하나의 화면으로 보입니다. 가까운 지점에서는 격자가 보이는 대신 구 전체가 시야를 채웁니다.', { x: 0.6, y: 5.05, w: 7.2, h: 1.0, fontSize: 12, color: C.accent6 });
  s.addImage({ path: D + 'geumgang_far.jpg', x: 8.2, y: 1.5, w: 4.5, h: 2.53, objectName: '원거리 대로 장면' });
  T(s, '원거리 대로 약 800m', { x: 8.2, y: 4.08, w: 4.5, h: 0.3, fontSize: 10, color: C.accent6 });
  s.addImage({ path: D + 'plaza_crop.jpg', x: 8.2, y: 4.45, w: 4.5, h: 2.1, objectName: '인접 광장 장면' });
  T(s, '인접 광장 약 115m', { x: 8.2, y: 6.6, w: 4.5, h: 0.3, fontSize: 10, color: C.accent6 });

  // 11 Ending
  s = pres.addSlide({ masterName: 'DARK', sectionTitle: '검증' });
  s.addText('마지막 3초 — 제목과 뜻을 세 가지 문자로 전합니다', { placeholder: 'title' });
  s.addImage({ path: D + 'ending_near.jpg', x: 0.6, y: 1.4, w: 6.6, h: 3.71, objectName: '엔딩 장면' });
  T(s, '한자 제목 · 한글 제목 · 한글 의미 · 영문 의미 · 낙관\n공통 문구: 한국의 정서가 스며든 진경산수 / True-view landscape steeped in Korean sentiment', { x: 0.6, y: 5.3, w: 6.6, h: 1.2, fontSize: 12, color: C.accent4 });
  W.forEach((w, i) => {
    const y = 1.4 + i * 1.3;
    T(s, w.h, { x: 7.6, y, w: 1.4, h: 1.1, fontSize: 18, bold: true, color: SAND, valign: 'middle' });
    T(s, w.ko, { x: 9.05, y: y + 0.12, w: 3.7, h: 0.45, fontSize: 14, bold: true, color: C.background1 });
    T(s, w.en, { x: 9.05, y: y + 0.58, w: 3.7, h: 0.4, fontSize: 12, italic: true, color: 'BDB7AA' });
  });

  // 12 Deliverables video
  s = pres.addSlide({ masterName: 'CONTENT', sectionTitle: '검증' });
  s.addText('제안과 함께 세 가지 영상을 드립니다', { placeholder: 'title' });
  s.addImage({ path: V + 'f00558.jpg', x: 9.75, y: 1.35, w: 2.95, h: 5.24, objectName: '세로 SNS 프레임', altText: '9:16 세로 버전 장면' });
  [['2분 9초', '풀버전 프로그램 · 16:9', '타이틀, 4작품, 엔딩 카드와 사운드. 관람 지점을 자동으로 순회합니다.'], ['15초', '컷다운 · 16:9', '작품별 가장 강한 순간을 디졸브로 잇고 제목·의미로 맺습니다.'], ['15초', '세로 SNS · 9:16', '구가 화면을 채우도록 확대하고, 앱 UI 영역을 피해 자막을 배치했습니다.']].forEach(([n, l, d], i) => {
    const y = 1.35 + i * 1.8;
    card(s, 0.6, y, 8.8, 1.55, TINT, 'video card ' + (i + 1));
    T(s, n, { x: 0.9, y: y + 0.2, w: 2.3, h: 1.1, fontSize: 32, bold: true, color: C.accent1, valign: 'middle' });
    T(s, l, { x: 3.3, y: y + 0.22, w: 5.9, h: 0.45, fontSize: 18, bold: true });
    T(s, d, { x: 3.3, y: y + 0.75, w: 5.9, h: 0.65, fontSize: 14, color: C.text2 });
  });
  T(s, '모든 영상 1080p · 30fps · 대외비 표기 포함', { x: 0.6, y: 6.75, w: 6, h: 0.25, fontSize: 10, color: C.accent6 });

  // 13 Pipeline
  pres.addSection({ title: '제작' });
  s = pres.addSlide({ masterName: 'CONTENT', sectionTitle: '제작' });
  s.addText('10단계 파이프라인, 두 번의 되돌림으로 품질을 지킵니다', { placeholder: 'title' });
  const steps = ['기획·사양', '원작·권리', '복원·분리', '입체화', '프리비즈', '애니·FX', '룩·합성', '구면 매핑', '현장 테스트', '납품·운영'];
  steps.forEach((st, i) => {
    const row = Math.floor(i / 5), col = row ? 4 - (i % 5) : i % 5;
    const x = 0.6 + col * 2.48, y = 1.7 + row * 2.3, key = i === 4 || i === 8;
    card(s, x, y, 2.18, 1.3, key ? RED : TINT, 'step ' + (i + 1));
    T(s, String(i + 1), { x: x + 0.2, y: y + 0.15, w: 0.6, h: 0.4, fontSize: 14, bold: true, color: key ? 'FFFFFF' : C.accent2 });
    T(s, st, { x: x + 0.2, y: y + 0.55, w: 1.9, h: 0.5, fontSize: 16, bold: true, color: key ? 'FFFFFF' : C.text1 });
    if (i < 9 && i !== 4) {
      const ax = row ? x - 0.3 : x + 2.18 + 0.02;
      s.addShape(pres.shapes.LINE, { x: ax, y: y + 0.65, w: 0.28, h: 0, line: { color: '8C8782', width: 1.5, endArrowType: 'triangle' }, flipH: !!row, objectName: 'arrow ' + (i + 1) });
    }
  });
  s.addShape(pres.shapes.LINE, { x: 0.6 + 4 * 2.48 + 1.09, y: 3.0, w: 0, h: 1.0, line: { color: '8C8782', width: 1.5, endArrowType: 'triangle' }, objectName: 'arrow 5-6' });
  T(s, '되돌림 ① 프리비즈에서 구도가 안 읽히면 → 입체화로\n되돌림 ② 현장 테스트에서 안 읽히면 → 룩·합성으로', { x: 0.6, y: 5.55, w: 9, h: 0.9, fontSize: 14, color: C.accent1, bold: true });

  // 14 Schedule
  s = pres.addSlide({ masterName: 'CONTENT', sectionTitle: '제작' });
  s.addText('14주 일정 — 11주차 현장 테스트, 14주차 송출', { placeholder: 'title' });
  const gx = 3.4, gw = 9.3, wk = gw / 14;
  for (let k = 0; k < 14; k++) T(s, 'W' + (k + 1), { x: gx + k * wk, y: 1.45, w: wk, h: 0.3, fontSize: 10, color: C.accent6, align: 'center' });
  const gant = [['기획·사양·권리', 1, 2, GOLD], ['소스 복원·레이어', 3, 5, GOLD], ['입체화·프리비즈', 4, 7, GOLD], ['애니메이션·FX', 6, 10, GOLD], ['룩·합성', 9, 11, GOLD], ['1차 현장 테스트', 11, 11, RED], ['수정·재인코딩', 12, 13, GOLD], ['최종 납품·송출', 14, 14, RED]];
  gant.forEach(([n, a, b, c], i) => {
    const y = 1.9 + i * 0.6;
    T(s, n, { x: 0.6, y, w: 2.7, h: 0.45, fontSize: 14, bold: c === RED, valign: 'middle', color: c === RED ? C.accent1 : C.text1 });
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: gx + (a - 1) * wk + 0.03, y: y + 0.06, w: (b - a + 1) * wk - 0.06, h: 0.33, rectRadius: 0.05, fill: { color: c, transparency: c === RED ? 0 : 25 }, line: { color: c, transparency: 100 }, objectName: 'bar ' + n });
  });
  T(s, '2027년 1월 4일 착수 가정. 현장 테스트 슬롯은 Sphere 운영 일정에 따르므로 1주차에 예약해야 합니다.', { x: 0.6, y: 6.75 - 0.05, w: 10, h: 0.3, fontSize: 11, color: C.accent6 });

  // 15 Risks
  s = pres.addSlide({ masterName: 'CONTENT', sectionTitle: '제작' });
  s.addText('리스크는 초기에 문서로 닫습니다', { placeholder: 'title' });
  [['원작 이미지 이용 범위', '작품 저작권은 소멸했지만 촬영본에는 이용 조건이 있습니다.', '소장처와 해외 상업 송출 범위까지 초기에 문서로 합의'], ['국보·보물 변형 논란', '원작 훼손으로 비칠 수 있습니다.', '고증 자문 검수, 엔딩 전 원작 구도를 온전히 보여줌'], ['Sphere 심의·사양 변경', '일정이 지연될 수 있습니다.', '1단계에서 사양 확정, 중간 시안 미리 제출'], ['현장 테스트 슬롯 부족', '실제 모습을 못 본 채 납품할 수 있습니다.', '계약에 최소 1회 + 수정 후 1회 테스트 포함']].forEach(([h, r, a], i) => {
    const x = 0.6 + (i % 2) * 6.15, y = 1.5 + Math.floor(i / 2) * 2.65;
    card(s, x, y, 5.95, 2.4, TINT, 'risk ' + (i + 1));
    T(s, h, { x: x + 0.3, y: y + 0.22, w: 5.4, h: 0.45, fontSize: 18, bold: true });
    T(s, r, { x: x + 0.3, y: y + 0.78, w: 5.4, h: 0.6, fontSize: 14, color: C.accent6 });
    T(s, '대응  ' + a, { x: x + 0.3, y: y + 1.45, w: 5.4, h: 0.75, fontSize: 14, bold: true, color: C.accent2 });
  });

  // 16 Next steps
  pres.addSection({ title: '다음 단계' });
  s = pres.addSlide({ masterName: 'CONTENT', sectionTitle: '다음 단계' });
  s.addText('승인해 주시면 세 가지를 먼저 진행합니다', { placeholder: 'title' });
  [['Sphere 기술팀 협의', '송출 템플릿·코덱·프레임레이트·밝기 기준 확정, 현장 테스트 슬롯 예약'], ['소장처 협의', '4작품 고해상도 촬영본과 해외 상업 송출 이용 허락'], ['W1 착수', '디렉터 승인 후 레이어 분리와 프리비즈 고도화 시작']].forEach(([h, d], i) => {
    const y = 1.55 + i * 1.6;
    seal(s, 0.6, y, i + 1, 0.6);
    T(s, h, { x: 1.45, y: y - 0.02, w: 6, h: 0.5, fontSize: 20, bold: true });
    T(s, d, { x: 1.45, y: y + 0.55, w: 6.2, h: 0.8, fontSize: 14, color: C.text2 });
  });
  card(s, 8.2, 1.5, 4.5, 4.8, TINT, 'confirm card');
  T(s, '확인 필요 사항', { x: 8.5, y: 1.75, w: 4, h: 0.45, fontSize: 18, bold: true, color: C.accent1 });
  T(s, ['송출 해상도·픽셀 매핑·좌표 원점', '코덱·비트레이트·프레임레이트', '색공간·감마·최대 밝기', '점멸·밝기 변화 심의 기준', '현장 테스트 횟수와 시점', '원작 촬영본 해상도와 이용 범위'].map((x, k, a) => ({ text: x, options: { bullet: true, breakLine: k < a.length - 1 } })), { x: 8.5, y: 2.35, w: 4, h: 3.7, fontSize: 14, color: C.text2, paraSpaceAfter: 8 });

  // 17 Closing
  s = pres.addSlide({ masterName: 'COVER', sectionTitle: '다음 단계' });
  s.addImage({ path: D + 'ending_crop.jpg', x: 5.6, y: 0, w: 7.733, h: 7.5, objectName: 'closing image' });
  s.addText('한국의 정서가\n스며든 진경산수', { placeholder: 'title' });
  s.addText('True-view landscape steeped in Korean sentiment\n감사합니다', { placeholder: 'body' });

  await pres.writeFile({ fileName: OUT });
  await applyTheme(OUT, THEME);
  console.log('wrote', OUT);
})();
