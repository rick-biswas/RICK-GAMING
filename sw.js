/* Rick Gaming — অ্যাডমিন নোটিফিকেশনের জন্য ছোট সার্ভিস ওয়ার্কার (index.html এর পাশেই রাখুন) */
self.addEventListener('install', function(){ self.skipWaiting(); });
self.addEventListener('activate', function(e){ e.waitUntil(self.clients.claim()); });
self.addEventListener('notificationclick', function(e){
  e.notification.close();
  var hash = (e.notification.data && e.notification.data.hash) || '#admin';
  e.waitUntil(self.clients.matchAll({type:'window', includeUncontrolled:true}).then(function(list){
    for (var i=0;i<list.length;i++){ if ('focus' in list[i]) return list[i].focus(); }
    return self.clients.openWindow(self.registration.scope + hash);
  }));
});
