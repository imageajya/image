import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import { access } from 'node:fs/promises';
import assert from 'node:assert/strict';
const candidates=[process.env.IMAGEVAULT_CHROME_PATH, 'C:/Program Files/Google/Chrome/Application/chrome.exe','C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'].filter(Boolean);
let executablePath;
for(const p of candidates) try { await access(p); executablePath=p; break; } catch {}
if(!executablePath) throw new Error('Set IMAGEVAULT_CHROME_PATH to a Chromium executable.');
const url='http://127.0.0.1:5178';
const vite=spawn(process.execPath,['node_modules/vite/bin/vite.js','preview','--host','127.0.0.1','--port','5178','--strictPort'],{stdio:'ignore',windowsHide:true});
let browser;
try {
 for(let i=0;i<35;i++){
   if(vite.exitCode!==null) throw new Error('Preview server exited.');
   try { if((await fetch(url)).ok) break; } catch {}
   if(i===34) throw new Error('Preview server unavailable.');
   await new Promise(r=>setTimeout(r,150));
 }
 browser=await chromium.launch({executablePath});
 const page=await browser.newPage({ viewport:{width:1440,height:900} });
 const errors=[];
 page.on('pageerror',e=>errors.push(e.message));
 await page.goto(url);
 await page.getByRole('heading',{name:'One home for your images.'}).waitFor();
 await page.getByRole('link',{name:'Get started'}).click();
 await page.getByRole('heading',{name:'Create an account'}).waitFor();
 assert.equal(await page.getByRole('button',{name:'Create account'}).isDisabled(),true);
 await page.getByText('Setup required',{exact:true}).waitFor();
 await page.goto(url+'/dashboard');
 await page.waitForURL('**/login');
 await page.getByRole('link',{name:'Forgot password?'}).click();
 await page.getByRole('heading',{name:'Forgot your password?'}).waitFor();
 await page.goto(url+'/auth/recovery');
 await page.getByText(/Missing or expired verification link/).waitFor();
 for(const width of [390,320]) {
   await page.setViewportSize({width,height:844});
   await page.goto(url);
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
 }
 assert.deepEqual(errors,[]);
 console.log('Passed: landing, register setup, protected dashboard, recovery error, desktop and 390/320px reflow.');
} finally {
 if(browser) await browser.close();
 vite.kill();
}
