# مرسل التنبيهات

يوصّل تنبيهات «وقتي» والبرنامج مسكر. يعرف الوقت بس، والاسم مقفول ومفتاحه ما يطلع من التلفون.

النشر بضغطة: [اضغط هني](https://deploy.workers.cloudflare.com/?url=https://github.com/Loptic32/waqti/tree/main/worker)، وخل كل الأسماء مثل ما هي. لازم يطلع العنوان نفس `PUSH_URL` بملف `js/config.js`.

إذا تغير العنوان، ينحط بمكانين بنفس الوقت: `PUSH_URL` داخل `js/config.js`، و`connect-src` داخل `index.html`. وبعدها يتغير رقم `V` بـ`sw.js`.

الاختبار: `node tests/worker.mjs`.

كله ضمن المجاني: طلب كل دقيقة، وقاعدة بيانات صغيرة.
