(function(){
  var root=document.documentElement,mq=window.matchMedia('(prefers-color-scheme: dark)');
  var pick='';
  function read(){
    try{pick=localStorage.getItem('theme');}catch(e){}
    if(pick!=='light'&&pick!=='dark')pick='';
  }
  function apply(){
    root.classList.toggle('dark',pick?pick==='dark':mq.matches);
    document.querySelectorAll('[data-theme-set]').forEach(function(b){
      var on=b.getAttribute('data-theme-set')===(pick||'system');
      b.classList.toggle('is-active',on);
      b.setAttribute('aria-pressed',String(on));
    });
  }
  read();
  apply();
  // Another tab changed the pick; a null key means the storage was cleared.
  window.addEventListener('storage',function(e){if(e.key==='theme'||e.key===null){read();apply();}});
  mq.addEventListener('change',apply);
  document.addEventListener('DOMContentLoaded',apply);
  document.addEventListener('click',function(e){
    var el=e.target.closest&&e.target.closest('[data-theme-toggle],[data-theme-set]');
    if(!el)return;
    var v=el.getAttribute('data-theme-set')||(root.classList.contains('dark')?'light':'dark');
    pick=v==='system'?'':v;
    // Absent key means "follow the system"; the auth pages rely on that.
    try{if(pick)localStorage.setItem('theme',pick);else localStorage.removeItem('theme');}catch(err){}
    apply();
  });
})();
