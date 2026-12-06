import {publicKeyOptions,credentialJSON,generatePassword} from './auth.mjs';
const $ = id => document.getElementById(id);
let session, vault, editing, worker, serial=0, generation=0, pending=new Map(), busy=false, dirty=false;
const form = $('entry-form');
const status = (text,tone='info') => {$('status').textContent=text;$('status').dataset.tone=tone;};
function stateBadge(state) {
  $('vault-state').textContent=state==='unlocked'?'Vault unlocked':state==='locked'?'Vault locked':'Signed out';
  $('vault-state').dataset.state=state;
}
function selectEntry() {
  for(const button of $('entries').querySelectorAll('button'))button.setAttribute('aria-pressed',String(button.dataset.id===editing?.id));
}
function clearEditor() {
  form.reset(); form.elements.password.type='password'; $('reveal').textContent='Show';$('reveal').setAttribute('aria-pressed','false');$('reveal').setAttribute('aria-label','Show saved password');
  editing=undefined;dirty=false;form.hidden=true;$('editor-empty').hidden=false;
  $('editor-title').textContent='New password';$('editor-mode').textContent='NEW ENTRY';
  $('editor-help').textContent='Add the details you want to keep together.';
  $('save-entry').textContent='Save password';$('delete-entry').hidden=true;selectEntry();
}
function discardChanges() {return !dirty || confirm('Discard your unsaved changes?');}
function openEditor() {
  form.hidden=false;$('editor-empty').hidden=true;selectEntry();
  if(matchMedia('(max-width: 640px)').matches)form.scrollIntoView({block:'start'});
  form.elements.title.focus({preventScroll:true});
}
function filterEntries() {
  const query=$('search').value.trim().toLowerCase();
  const items=[...$('entries').children];let visible=0;
  for(const item of items) {
    const text=item.querySelector('.entry-name').textContent+' '+item.querySelector('.entry-username').textContent;
    item.hidden=!text.toLowerCase().includes(query);if(!item.hidden)visible++;
  }
  $('entry-count').textContent=String(items.length);
  $('empty-state').hidden=items.length!==0;
  $('no-results').hidden=items.length===0 || visible!==0;
  $('search-result').textContent=query&&items.length?`${visible} of ${items.length} entries` : '';
}
function lock() {
  generation++;
  worker?.terminate(); worker=undefined;
  for (const item of pending.values()) item.reject(Error('Vault locked'));
  pending.clear();
  $('entries').replaceChildren(); clearEditor(); $('master').value=''; $('confirm').value='';$('token').value='';
  $('master').type='password';$('confirm').type='password';$('toggle-master').textContent='Show';$('toggle-master').setAttribute('aria-pressed','false');$('toggle-master').setAttribute('aria-label','Show master password');
  $('search').value='';$('search-result').textContent='';$('entry-count').textContent='0';
  $('empty-state').hidden=true;$('no-results').hidden=true;$('lock').hidden=true;
  $('unlocked').hidden=true; $('unlock-form').hidden=false;
  stateBadge(session?'locked':'signed-out');
}
function rpc(operation,data={}) {
  if (!worker) {
    worker = new Worker('/worker.js');
    worker.onmessage=({data})=>{
      if (data.locked) {lock();status('Vault locked.');return;}
      const item=pending.get(data.id); if (!item) return;
      pending.delete(data.id);
      if (data.error) {item.reject(Error(item.operation==='unlock'?'Could not unlock your vault. Check your master password and try again.':'Could not verify the encrypted data. Your vault has been locked.')); lock();}
      else item.resolve(data.result);
    };
    worker.onerror=()=>{lock();status('Encryption worker failed. Vault locked.');};
  }
  return new Promise((resolve,reject)=>{
    const id=++serial;pending.set(id,{resolve,reject,operation});worker.postMessage({id,operation,...data});
  });
}
async function request(path,method='GET',body) {
  const headers={}; if (body !== undefined) headers['Content-Type']='application/json';
  if (session && method !== 'GET') headers['X-CSRF-Token']=session.csrf_token;
  const response=await fetch('/api/v1/'+path,{method,headers,credentials:'same-origin',cache:'no-store',redirect:'error',
    signal:AbortSignal.timeout(15000),body:body===undefined?undefined:JSON.stringify(body)});
  if (!response.ok) {
    if (response.status===401) {session=undefined;lock();$('signed-in').hidden=true;$('signed-out').hidden=false;}
    const error=Error(response.status===409?'This entry changed. Refresh the list, then reopen it before editing again.':
      response.status===429?'Too many requests. Wait a minute before trying again.':
      response.status===403?'For your security, sign out and sign in again before trying this action.': 'Could not complete the request. Please try again ('+response.status+').');
    error.status=response.status;throw error;
  }
  return response.status===204 || response.status===201 ? undefined : response.json();
}
async function ceremony(kind,body) {
  const register=kind!=='login';
  const {options}=await request('auth/'+kind+'/begin','POST',body);
  const parsed=publicKeyOptions(options,register);
  const credential=register?await navigator.credentials.create(parsed):await navigator.credentials.get(parsed);
  if (!credential) throw Error('Passkey operation canceled');
  return request('auth/'+kind+'/finish','POST',credentialJSON(credential));
}
function configureVaultForm() {
  const create=!vault;
  $('unlock-heading').textContent=create?'Create your vault':'Unlock your vault';
  $('unlock-description').textContent=create?'Choose the master password you’ll use to unlock your vault on all your devices.':'Your passkey signed you in. Enter your master password to access your saved passwords.';
  $('unlock-submit').textContent=create?'Create vault':'Unlock vault';
  $('master').minLength=create?16:1;$('create-warning').hidden=!create;
  $('confirm-label').hidden=!create;$('confirm').required=create;
}
async function loadSession() {
  session=await request('auth/session');
  $('signed-out').hidden=true;$('signed-in').hidden=false;lock();
  try {vault=await request('vault');}
  catch(error) {if(error.status!==404) throw error;vault=undefined;}
  configureVaultForm();
  status(!vault?'Choose a unique master password of at least 16 characters.':'Signed in. Unlock with your master password.');
  $('master').focus();
}
async function list() {
  const current=generation;
  const nodes=[];let after='';let count=0;
  do {
    const rows=await request('entries?limit=100'+(after?'&after='+after:''));
    for (const row of rows) {
      if (++count>10000) throw Error('Entry limit exceeded');
      if (row.deleted) continue;
      const record=await rpc('decrypt',{entry:row});
      if (generation!==current) return;
      const li=document.createElement('li');
      const edit=document.createElement('button');edit.className='entry-button';edit.dataset.id=row.id;
      edit.setAttribute('aria-pressed',String(editing?.id===row.id));
      const monogram=document.createElement('span');monogram.className='entry-monogram';monogram.setAttribute('aria-hidden','true');monogram.textContent=Array.from(record.title)[0].toUpperCase();
      const copy=document.createElement('span');copy.className='entry-copy';
      const title=document.createElement('span');title.className='entry-name';title.textContent=record.title;
      const username=document.createElement('span');username.className='entry-username';username.textContent=record.username||'No username';
      const chevron=document.createElement('span');chevron.className='entry-chevron';chevron.setAttribute('aria-hidden','true');chevron.textContent='›';
      copy.append(title,username);edit.append(monogram,copy,chevron);
      // Keep only IDs/revisions in handlers; decrypt again when editing.
      edit.onclick=()=>run(async()=>{
        if(!discardChanges())return;
        const fresh=await request('entries/'+row.id);
        const value=await rpc('decrypt',{entry:fresh});
        if(generation!==current)return;
        clearEditor();editing={id:row.id,revision:fresh.revision};
        for(const field of ['title','username','password','url','notes']) form.elements[field].value=value[field];
        $('editor-title').textContent='Edit password';$('editor-mode').textContent='SAVED ENTRY';
        $('editor-help').textContent='Update the details below, then save your changes.';
        $('save-entry').textContent='Save changes';$('delete-entry').hidden=false;openEditor();
        status('Entry opened. Your password is hidden until you choose Show.');
      });
      li.append(edit);nodes.push(li);
    }
    if(generation!==current)return;
    if(rows.length<100)break;
    const next=rows.at(-1).id;
    if(next<=after)throw Error('Invalid pagination');
    after=next;
  } while(true);
  if(generation===current){$('entries').replaceChildren(...nodes);filterEntries();}
}
async function run(action,message) {
  if(busy)return;busy=true;
  if(message)status(message);
  for(const button of document.querySelectorAll('button'))button.disabled=button.id!=='lock';
  try {await action();}
  catch(error) {
    if(error.name==='NotAllowedError') {
      if(!session)$('passkey-help').open=true;
      status('No passkey was selected. Try again, or check that your password manager is enabled.','error');
    } else status(error.name==='TimeoutError'?'The request timed out. Check your connection and try again.':error.message,'error');
  }
  finally {busy=false;for(const button of document.querySelectorAll('button'))button.disabled=false;}
}
$('login').onclick=()=>run(async()=>{await ceremony('login');await loadSession();},'Waiting for your passkey. Follow your device’s sign-in prompt…');
$('enroll-form').onsubmit=event=>{event.preventDefault();run(async()=>{
  const token=$('token').value;$('token').value='';
  await ceremony('bootstrap',{enrollment_token:token});status('Passkey enrolled. Sign in to continue.');
});};
$('add-passkey').onclick=()=>run(async()=>{lock();await ceremony('register');$('account-settings').open=false;status('Passkey added. You can now use it to sign in.','success');});
$('unlock-form').onsubmit=event=>{event.preventDefault();run(async()=>{
  const password=$('master').value;const confirmation=$('confirm').value;
  $('master').value='';$('confirm').value='';
  if(!vault&&password!==confirmation)throw Error('Master passwords do not match');
  const current=generation;
  if(!vault) {
    const id=crypto.randomUUID();
    const envelope=await rpc('create',{password,owner:session.owner,vault:id});
    if(generation!==current)return;
    try {await request('vault','PUT',{id,expected_revision:0,envelope});vault=await request('vault');configureVaultForm();}
    catch(error){lock();throw error;}
  } else await rpc('unlock',{password,owner:session.owner,vault:vault.id,envelope:vault.envelope});
  if(generation!==current)return;
  $('unlock-form').hidden=true;$('unlocked').hidden=false;
  $('lock').hidden=false;stateBadge('unlocked');
  await list();status('Vault unlocked. Choose an entry or add a new password.','success');
},'Unlocking your vault…');};
$('entry-form').onsubmit=event=>{event.preventDefault();run(async()=>{
  const current=generation;
  const record=Object.fromEntries(['title','username','password','url','notes'].map(name=>[name,form.elements[name].value]));
  const id=editing?.id??crypto.randomUUID();const expected=editing?.revision??0;
  const encrypted=await rpc('encrypt',{entry:id,revision:expected+1,record});
  if(generation!==current)return;
  await request('entries/'+id,'PUT',{expected_revision:expected,...encrypted});
  clearEditor();await list();status('Password saved. Your changes are encrypted.','success');
},'Encrypting and saving your changes…');};
form.addEventListener('input',()=>{dirty=true;});
$('new-entry').onclick=()=>{if(busy||!discardChanges())return;clearEditor();openEditor();status('Add an account below. Only the website or app name is required.');};
$('generate').onclick=()=>{form.elements.password.value=generatePassword();dirty=true;status('Strong password generated. Save the entry to keep it.');};
$('reveal').onclick=()=>{const show=form.elements.password.type==='password';form.elements.password.type=show?'text':'password';$('reveal').textContent=show?'Hide':'Show';$('reveal').setAttribute('aria-pressed',String(show));$('reveal').setAttribute('aria-label',show?'Hide saved password':'Show saved password');};
$('toggle-master').onclick=()=>{const show=$('master').type==='password';$('master').type=$('confirm').type=show?'text':'password';$('toggle-master').textContent=show?'Hide':'Show';$('toggle-master').setAttribute('aria-pressed',String(show));$('toggle-master').setAttribute('aria-label',show?'Hide master password':'Show master password');};
$('delete-entry').onclick=()=>run(async()=>{
  if(!editing||!confirm('Delete this saved entry? This cannot be undone.'))return;
  await request('entries/'+editing.id,'DELETE',{expected_revision:editing.revision});
  clearEditor();await list();status('Entry deleted.','success');
});
$('cancel').onclick=()=>{if(discardChanges()){clearEditor();status('Editor closed.');}};
$('search').oninput=filterEntries;
$('refresh').onclick=()=>run(async()=>{await list();status('Your entry list is up to date.','success');},'Refreshing your entries…');
$('lock').onclick=()=>{lock();status('Vault locked. Enter your master password to unlock again.');};
$('logout').onclick=()=>{lock();run(async()=>{
  await request('auth/logout','POST');session=undefined;vault=undefined;
  stateBadge('signed-out');
  $('signed-in').hidden=true;$('signed-out').hidden=false;status('Signed out.');
});};
document.addEventListener('visibilitychange',()=>{if(document.hidden){lock();if(session)status('Vault locked because you switched tabs or apps. Enter your master password to continue.');}});
window.addEventListener('pagehide',lock);
if (!window.isSecureContext || !navigator.credentials || !window.Worker) status('A trusted HTTPS connection and a browser supporting passkeys and workers are required.');
else run(async()=>{try{await loadSession();}catch(error){if(error.status!==401)throw error;status('Sign in with your passkey.');}});
