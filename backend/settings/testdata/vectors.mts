// Prints what the settings code of Node makes of the cases below.
import { parse, print, vary } from '../../../harness/vectors/cases.mts'

const lib = `${process.cwd()}/src/lib`
const restore = await import(`${lib}/guestFileRestore/settings.ts`)
const moves = await import(`${lib}/vdc/move/settings.ts`)
const usage = await import(`${lib}/vdc/usageHistory/settings.ts`)
const { normalizeBasemapSettings } = await import(`${lib}/map/basemap.ts`)
const { normalizeReportTemplate } = await import(`${lib}/reports/templateSettings.ts`)
const { sanitizeAppearance } = await import(`${lib}/appearance/schema.ts`)
const schemaIn = (m: object) => parse(Object.values(m).find((v: any) => typeof v?.safeParse === 'function'))

vary('restore', { agentEnabled: false, sshEnabled: true, agentMaxBytes: 2 ** 20, agentParallelWrites: 16, defaultConflict: 'skip', restoredPrefix: 'R-', defaultCustomDirLinux: '~/x',
  defaultCustomDirWindows: 'D:\\x', sshConnectTimeoutSec: 5, maxConcurrentJobs: 1, jobRetentionDays: 365, spoolDir: ' /tmp ', spoolMinFreeBytes: 0, sourceStallTimeoutSec: 3600 }, {
  restoredPrefix: ['a/b', 'a\\b', '😀'.repeat(32), '😀'.repeat(33)], defaultCustomDirLinux: ['~', '~x', '/a', 'a'], defaultCustomDirWindows: ['C:/', 'C:', 'é:\\'], agentMaxBytes: [2 ** 36, 2 ** 36 + 1, 5],
  spoolDir: ['x', '/' + 'x'.repeat(1024)], maxConcurrentJobs: [20, 21] })
vary('moves', { tenantSelfService: false, maxConcurrentPerTenant: 2, bwlimitMiBps: 100000 }, { bwlimitMiBps: [100001] })
vary('usage', { enabled: false, intervalMinutes: 1440, retentionDays: 3650 }, { intervalMinutes: [1441, 0], retentionDays: [3651] })
const tile = 'https://t.example/{z}/{x}/{y}.png'
vary('map', { provider: 'custom', lightUrl: ` ${tile} `, darkUrl: tile, attribution: '&copy; <a href="https://a.example">A</a>' }, { attribution: [
  '<a href="https://a.example/x?y=1&z=2" target="_blank">A <b>b</b></a> & "q"', "<A HREF='http://b.example' target=_blank>B</A >", '<a href=https://c.example>C</a>', '<a href="javascript:alert(1)">x</a>',
  '<a href="//x">x</a>', '<a href="https://">x</a>', '<a href="https://exa mple">x</a>', '<a title="x>y" href="https://a.example">z</a>', '<a\nhref="https://a.example"\n>multi\nline</a>', '<a href="https://a.example">1</a><a href="ftp://b">2</a><a href="https://c.example">3</a>',
  '<script>x</script>', '<a xhref="https://a.example">x</a>', '<a data-x="1" href = "https://a.example/\'x">x</a>', '<a href=\'https://a.example/"x\'>x</a>', '<a href="https://a.example" target="_blankx">x</a>', '<a\u00a0href="HTTPS://A.example">x</a>',
  '<a href="https:///a.example">x</a>', '<a href="https://a.example:99999">x</a>', '<a href="https://[::1]/">x</a>', '<a href="https://user:p@a.example">x</a>', '<a href="https://é.example">x</a>', '<a>x</a>', '<a href="https://?x">x</a>', '<a href="https://%zz">x</a>',
  '<a href="https://a_b.example">x</a>', '<a href="https://a<b">x</a>'] })
vary('report', { pageSize: 'Letter', orientation: 'landscape', fontFamily: 'serif', baseFontSize: 11, primaryColor: 'abc', showLogo: false, coverSubtitle: ' s ', coverNote: 'n', headerText: 'h', footerText: '', showPageNumbers: false, customCss: 'a{}' }, {
  baseFontSize: ['9', ' 11 ', '1e1', [9], ['11'], true, 10, '9.0'], primaryColor: ['#ABC', '#aabbccdd', ' #123456 ', '##123', 'xyz'], coverSubtitle: ['😀'.repeat(121)],
  customCss: ['a\0b', '</style>', '< / STYLE', '@import "x"', '@IMPORTx', 'a{b:url(http://x)}', 'a{b:url( "data:x")}', 'a{b:url()}', 'a{b:URL(\'DATA:x\')}', 'a{b:attr(x url, "http://y")}', 'a{b:image-set("x")}', 'x\\y', 'é'.repeat(16384), 'é'.repeat(16385), 'a{b:éurl(x)}', 'curl(x)'] })
vary('appearance', { mode: 'dark', skin: 'bordered', semiDark: true, layout: 'hidden', navbarContentWidth: 'wide', contentWidth: 'compact', footerContentWidth: 'wide', primaryColor: '#a1b2c3', globalTheme: 'oneDark', lightBackground: 'mint', density: 'spacious',
  customBorderRadius: 24, blurIntensity: 0, fontSize: 12, uiScale: 120, refreshInterval: 300, inventoryTagStyle: 'dense' }, { customBorderRadius: [null, 23.5, 24.4, 24.5, -0.4, '5'], blurIntensity: [null, 11.5], fontSize: [17.5, 18.5, 11.5], uiScale: [80, 79.5], refreshInterval: [5, 7, '5'], primaryColor: ['#ABC'] })

print({
  restore: schemaIn(restore), moves: schemaIn(moves), usage: schemaIn(usage), map: normalizeBasemapSettings, appearance: sanitizeAppearance,
  report: v => { const r = normalizeReportTemplate(v); return { value: r.value, css: r.cssError ?? '' } },
})
