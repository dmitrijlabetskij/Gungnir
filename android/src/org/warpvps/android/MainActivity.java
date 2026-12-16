package org.warpvps.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.text.TextWatcher;
import android.text.Editable;
import android.text.method.PasswordTransformationMethod;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.BaseAdapter;
import android.widget.AbsListView;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

public final class MainActivity extends Activity {
    private static final int VPN_PERMISSION=1, PROFILE_FILE=2;
    private static final int TEXT=0xFFF0F6F4, MUTED=0xFFA3B6B1, GREEN=0xFF91E4CA;
    private static final int BASE=0xFF101718, CARD=0xFF1B2628, EDGE=0xFF29393A;
    private final Handler handler=new Handler(Looper.getMainLooper());
    private final ExecutorService worker=Executors.newFixedThreadPool(3);
    private SharedPreferences prefs;
    private Store store;
    private NativeTools tools;
    private LinearLayout root, content;
    private TextView status, progress, pingResult;
    private Button mainAction;
    private int page, screen, busy;
    private boolean permissionWarpOnly;
    private FeedPage feedPage, monitoredPage;
    private String lastStatus="";
    private String lastPing="";
    private String screenError="";

    private final Runnable tick=new Runnable() {
        @Override public void run() {
            if(status!=null && !lastStatus.equals(WarpService.status)) {
                lastStatus=WarpService.status;
                status.setText(lastStatus);
            }
            if(mainAction!=null) {
                String label=WarpService.requested?"Отключить":"Подключить";
                if(!label.contentEquals(mainAction.getText())) mainAction.setText(label);
            }
            handler.postDelayed(this,450);
        }
    };

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if(Build.VERSION.SDK_INT>=30) getWindow().setDecorFitsSystemWindows(false);
        store=Store.open(this);
        prefs=store.preferences;
        tools=new NativeTools(this);
        worker.execute(()->WarpRoutes.refresh(getApplicationContext(),tools));
        show(0);
    }

    private void show(int target) {
        feedPage=null;
        page=target;
        switch(target) {
            case 1: subscriptions(); break;
            case 2: routes(); break;
            case 3: settings(); break;
            default: connection();
        }
    }

    private void frame(String title,boolean scroll) {
        screen++;
        screenError="";
        status=null;
        mainAction=null;
        pingResult=null;
        root=new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BASE);
        if(Build.VERSION.SDK_INT>=30) {
            root.setOnApplyWindowInsetsListener((view,insets)->{
                Insets viewport=insets.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout()|WindowInsets.Type.ime());
                view.setPadding(viewport.left,viewport.top,viewport.right,viewport.bottom);
                return WindowInsets.CONSUMED;
            });
        }
        setContentView(root);

        LinearLayout header=column();
        header.setPadding(dp(20),dp(17),dp(20),dp(12));
        TextView heading=text(title,27,TEXT);
        heading.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        header.addView(heading);
        progress=text("",13,GREEN);
        progress.setPadding(0,dp(8),0,0);
        header.addView(progress);
        updateProgress();
        root.addView(header);

        content=column();
        content.setPadding(dp(19),0,dp(19),dp(14));
        if(scroll) {
            ScrollView view=new ScrollView(this);
            view.addView(content);
            root.addView(view,new LinearLayout.LayoutParams(-1,0,1));
        } else root.addView(content,new LinearLayout.LayoutParams(-1,0,1));

        LinearLayout nav=new LinearLayout(this);
        nav.setPadding(dp(8),dp(5),dp(8),dp(7));
        nav.setBackgroundColor(CARD);
        String[] names={"VPN","Подписки","Правила","Настройки"};
        for(int i=0;i<names.length;i++) {
            int target=i;
            TextView item=text(names[i],14,page==i?GREEN:MUTED);
            item.setGravity(Gravity.CENTER);
            item.setTypeface(Typeface.DEFAULT,page==i?Typeface.BOLD:Typeface.NORMAL);
            if(page==i) item.setBackground(shape(0xFF253E38,13,0));
            item.setOnClickListener(v->show(target));
            nav.addView(item,new LinearLayout.LayoutParams(0,dp(46),1));
        }
        root.addView(nav);
    }

    private void connection() {
        frame(getApplicationInfo().loadLabel(getPackageManager()).toString(),true);
        LinearLayout card=card(content);
        status=text(WarpService.status,19,GREEN);
        status.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        lastStatus=WarpService.status;
        card.addView(status);
        mainAction=button(WarpService.requested?"Отключить":"Подключить",true,()->{
            if(WarpService.requested) stopVpn();
            else connect(false);
        });
        add(card,mainAction,14);
        add(card,button("WARP без VPS",false,()->connect(true)),4);

        LinearLayout vps=card(content);
        label(vps,"Сервер VPS");
        try {
            Store.Node selected=Store.parseNode(prefs.getString("vps",""));
            vps.addView(text(selected.title,17,TEXT));
            vps.addView(text(selected.server,13,MUTED));
            try { vps.addView(text(labelCore(Config.engine(selected.uri,prefs.getString("engine",Config.AUTO))),13,MUTED)); }
            catch(org.json.JSONException mismatch) { vps.addView(text(mismatch.getMessage(),13,0xFFFFB4AB)); }
        } catch(Exception error) { vps.addView(text("Сервер ещё не выбран",15,MUTED)); }
        add(vps,button("Выбрать из подписки",false,()->show(1)),8);
        add(vps,button("Вставить ссылку VPS",false,this::editVps),2);
        add(content,button("Пинг через прокси",false,this::pingActive),10);
        pingResult=text(lastPing,14,MUTED);
        pingResult.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        add(content,pingResult,5);
    }

    private void pingActive() {
        WarpService.Access access=WarpService.access;
        if(access==null) { toast("Сначала подключите VPN"); return; }
        String url=prefs.getString("ping-url",Store.DEFAULT_PING);
        perform("Проверка прокси…",()->tools.ping(url,new JSONArray().put(access.probePort),access.password,null),result->{
            long ms=result.optLong(0,-1);
            lastPing=ms<0?"Прокси не ответил":ms+" мс через "+access.engine;
            if(pingResult!=null) pingResult.setText(lastPing);
            else toast(lastPing);
        });
    }

    private void subscriptions() {
        frame("Подписки",true);
        add(content,button("Добавить подписку",true,()->editFeed(null)),0);
        try {
            List<Store.Feed> feeds=store.feeds();
            if(feeds.isEmpty()) add(content,text("Подписки ещё не добавлены",15,MUTED),16);
            for(Store.Feed f:feeds) {
                LinearLayout entry=card(content);
                label(entry,f.name);
                add(entry,button("Открыть список",false,()->openFeed(f)),7);
                add(entry,button("Изменить подписку",false,()->editFeed(f)),2);
            }
        } catch(Exception error) { add(content,text("Не удалось прочитать подписки",15,MUTED),12); }
    }

    private void editFeed(Store.Feed original) {
        LinearLayout form=dialogContent();
        EditText name=field("Название",original==null?"":original.name,false);
        EditText url=field("URL подписки",original==null?"":original.url,true);
        form.addView(name);
        add(form,url,8);
        add(form,pasteButton(url),3);
        AlertDialog.Builder builder=new AlertDialog.Builder(this).setTitle(original==null?"Новая подписка":"Изменить подписку")
                .setView(form).setNegativeButton("Отмена",null).setPositiveButton("Сохранить",null);
        if(original!=null) builder.setNeutralButton("Удалить",(dialog,which)->confirm("Удалить подписку?",
                "Сохранённый список этой подписки будет удалён.",()->{
                    try {
                        store.removeFeed(original);
                        if(monitoring(original)) monitoredPage.cancel();
                        subscriptions();
                    }
                    catch(Exception error) { toast("Не удалось удалить подписку"); }
                }));
        AlertDialog dialog=builder.create();
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view->{
            try {
                Store.Feed saved=store.saveFeed(original,value(name),value(url));
                if(original!=null && monitoring(original)) monitoredPage.cancel();
                dialog.dismiss();
                openFeed(saved);
            } catch(Exception error) { name.setError(error.getMessage()); }
        });
    }

    private void openFeed(Store.Feed feed) {
        if(monitoring(feed)) { monitoredPage.open(); return; }
        perform("Открытие сохранённой копии…",()->store.cached(feed),nodes->new FeedPage(feed,nodes,false).open());
    }

    private boolean monitoring(Store.Feed feed) {
        return monitoredPage!=null && feed.id.equals(monitoredPage.feed.id);
    }

    private final class FeedPage {
        final Store.Feed feed;
        final boolean choosingEntry;
        final List<Store.Node> nodes=new ArrayList<>();
        final List<Integer> order=new ArrayList<>();
        long[] latency;
        boolean[] checked;
        NativeTools.Job sweep;
        TextView stats;
        ListView list;
        Button sweepButton;
        Rows adapter;
        String filter="";
        boolean scrolling;
        boolean hasCachedNodes;

        FeedPage(Store.Feed feed,List<Store.Node> cached,boolean choosingEntry) {
            this.feed=feed; this.choosingEntry=choosingEntry; setNodes(cached);
        }

        void setNodes(List<Store.Node> values) {
            nodes.clear();
            hasCachedNodes=!values.isEmpty();
            for (Store.Node node : values) if (choosingEntry || node.vps) nodes.add(node);
            latency=new long[nodes.size()];
            checked=new boolean[nodes.size()];
            filter();
        }

        void open() {
            feedPage=this;
            frame(choosingEntry ? "Выбрать первичный сервер" : feed.name,false);
            stats=text("",13,MUTED);
            add(content,stats,0);
            LinearLayout actions=new LinearLayout(MainActivity.this);
            add(actions,button("Обновить",true,this::update),0);
            if (!choosingEntry) {
                sweepButton=button("Проверить все",false,this::toggleSweep);
                add(actions,sweepButton,0);
            }
            // Equal-width actions keep the controls usable on smaller screens.
            for(int i=0;i<actions.getChildCount();i++)
                actions.getChildAt(i).setLayoutParams(new LinearLayout.LayoutParams(0,-2,1));
            add(content,actions,5);
            EditText search=field("Найти сервер","",false);
            filter="";
            filter();
            search.addTextChangedListener(watch(value->{ filter=value.toLowerCase(java.util.Locale.ROOT); filter(); }));
            add(content,search,3);
            list=new ListView(MainActivity.this);
            list.setDivider(new android.graphics.drawable.ColorDrawable(EDGE));
            list.setDividerHeight(dp(1));
            scrolling=false;
            list.setOnScrollListener(new AbsListView.OnScrollListener() {
                @Override public void onScrollStateChanged(AbsListView view,int state) {
                    scrolling=state!=SCROLL_STATE_IDLE;
                    if(!scrolling) scheduleRows();
                }
                @Override public void onScroll(AbsListView view,int first,int visible,int total) {}
            });
            adapter=new Rows();
            list.setAdapter(adapter);
            list.setOnItemClickListener((parent,view,position,id)->{
                if(position<order.size()) select(nodes.get(order.get(position)));
            });
            content.addView(list,new LinearLayout.LayoutParams(-1,0,1));
            refreshStats();
        }

        void update() {
            WarpService.Access access=WarpService.access;
            if(access==null) { toast("Подключите VPN или запустите WARP без VPS"); return; }
            cancel();
            boolean warp="masque".equals(prefs.getString("subscription-route","auto"));
            perform("Обновление подписки…",()->store.update(feed,tools,access,warp),updated->{
                cancel();
                setNodes(updated);
                refreshStats();
                toast("Подписка обновлена");
            });
        }

        void filter() {
            order.clear();
            for(int i=0;i<nodes.size();i++) {
                Store.Node node=nodes.get(i);
                if(filter.isEmpty() || (node.title+" "+node.server).toLowerCase(java.util.Locale.ROOT).contains(filter)) order.add(i);
            }
            order.sort(Comparator.comparingLong((Integer i)->!checked[i]?Long.MAX_VALUE-1:latency[i]<0?Long.MAX_VALUE:latency[i]).thenComparingInt(i->i));
            if(adapter!=null) adapter.notifyDataSetChanged();
        }

        void refreshStats() {
            int good=0,tested=0;
            for(int i=0;i<checked.length;i++) if(checked[i]) { tested++; if(latency[i]>=0) good++; }
            if (choosingEntry) {
                stats.setText(nodes.isEmpty() ? "Сохранённых серверов нет. Обновите подписку" : feed.name);
            } else {
                stats.setText(nodes.isEmpty() ? (hasCachedNodes ? "В подписке нет серверов для VPS" : "Сохранённой копии пока нет")
                        : "Серверов "+nodes.size()+"  ·  Проверено "+tested+"  ·  Доступно "+good);
            }
            if(sweepButton!=null) {
                sweepButton.setText(sweep==null?"Проверить все":"Остановить");
                sweepButton.setEnabled(!nodes.isEmpty());
            }
        }

        void select(Store.Node node) {
            if (choosingEntry) {
                new AlertDialog.Builder(MainActivity.this).setTitle(node.title).setMessage(node.server)
                        .setNegativeButton("Отмена",null).setPositiveButton("Выбрать первичным",(d,w)->saveEntry(feed,node)).show();
                return;
            }
            new AlertDialog.Builder(MainActivity.this).setTitle(node.title).setMessage(node.server)
                    .setNegativeButton("Отмена",null).setPositiveButton("Выбрать VPS",(d,w)->{
                        prefs.edit().putString("vps",node.uri).apply();
                        cancel();
                        show(0);
                        if(WarpService.requested) toast("VPS выбран. Переподключитесь для применения");
                    }).show();
        }

        void cancel() {
            if(sweep!=null) { sweep.cancel(); sweep=null; }
            if(monitoredPage==this) monitoredPage=null;
            if(stats!=null) refreshStats();
        }

        void toggleSweep() {
            if(sweep!=null) { cancel(); return; }
            WarpService.Access access=WarpService.access;
            if(access==null) { toast("Подключите VPN или запустите WARP без VPS"); return; }
            if(monitoredPage!=null) monitoredPage.cancel();
            monitoredPage=this;
            sweep=new NativeTools.Job();
            NativeTools.Job job=sweep;
            boolean[] observed=new boolean[nodes.size()];
            long[] measured=new long[nodes.size()];
            List<Store.Node> snapshot=new ArrayList<>(nodes);
            refreshStats();
            worker.execute(()->{
                try {
                    List<Integer> indices=new ArrayList<>();
                    for(int i=0;i<snapshot.size();i++) indices.add(i);
                    int cursor=0;
                    WarpService.Access previous=access;
                    long reconnectDeadline=0;
                    while(!job.cancelled) {
                        WarpService.Access current=WarpService.access;
                        if(current==null) {
                            if(!WarpService.requested) break;
                            long now=android.os.SystemClock.elapsedRealtime();
                            if(reconnectDeadline==0) reconnectDeadline=now+60000;
                            else if(now>=reconnectDeadline) throw new IOException("VPN не восстановился. Запустите проверку снова");
                            Thread.sleep(1000);
                            continue;
                        }
                        reconnectDeadline=0;
                        if(current!=previous) {
                            previous=current;
                            indices.clear();
                            for(int i=0;i<snapshot.size();i++) indices.add(i);
                        }
                        Sweep tester=new Sweep(MainActivity.this,current,prefs.getString("ping-url",Store.DEFAULT_PING),
                                prefs.getString("engine",Config.AUTO));
                        try {
                            tester.pass(snapshot,indices,job,(index,ms)->{
                                observed[index]=true;
                                measured[index]=ms;
                                handler.post(()->{
                                    if(sweep!=job) return;
                                    latency[index]=ms;
                                    checked[index]=true;
                                    scheduleRows();
                                });
                            });
                        } catch(Exception error) {
                            if(current==WarpService.access) throw error;
                            continue;
                        }
                        for(int wait=0;wait<45&&!job.cancelled&&current==WarpService.access;wait++) Thread.sleep(1000);
                        if(job.cancelled) break;
                        indices.clear();
                        for(int i=0;i<observed.length;i++) if(observed[i]&&measured[i]>=0) indices.add(i);
                        for(int n=0;n<Math.min(24,observed.length);n++) {
                            int i=(cursor+n)%observed.length;
                            if(!observed[i] || measured[i]<0) indices.add(i);
                        }
                        if(observed.length>0) cursor=(cursor+24)%observed.length;
                    }
                } catch(Exception error) {
                    if(!job.cancelled) handler.post(()->toast(safe(error)));
                } finally {
                    handler.post(()->{ if(sweep==job) cancel(); });
                }
            });
        }

        boolean pendingRows;
        void scheduleRows() {
            if(pendingRows)return;
            pendingRows=true;
            handler.postDelayed(()->{
                pendingRows=false;
                if(feedPage==this) {
                    if(!scrolling) filter();
                    refreshStats();
                }
            },200);
        }

        final class Rows extends BaseAdapter {
            @Override public int getCount(){ return order.size(); }
            @Override public Object getItem(int position){ return nodes.get(order.get(position)); }
            @Override public long getItemId(int position){ return order.get(position); }
            @Override public boolean hasStableIds(){ return true; }
            @Override public View getView(int position,View convert,ViewGroup parent) {
                LinearLayout row;
                if(convert==null) {
                    row=column(); row.setPadding(dp(10),dp(11),dp(8),dp(10));
                    row.addView(text("",16,TEXT)); row.addView(text("",13,MUTED));
                } else row=(LinearLayout)convert;
                int id=order.get(position);
                Store.Node node=nodes.get(id);
                ((TextView)row.getChildAt(0)).setText(node.title);
                ((TextView)row.getChildAt(1)).setText(node.server+(checked[id]?
                        latency[id]<0?" · нет ответа":" · "+latency[id]+" мс":""));
                return row;
            }
        }
    }

    private void routes() {
        frame("Маршрутизация",true);
        add(content,text("Применяется первое совпавшее правило. Новые правила вступают в силу при подключении.",14,MUTED),0);
        if(WarpService.requested) {
            status=text(WarpService.status,14,GREEN);
            lastStatus=WarpService.status;
            add(content,status,6);
            add(content,button("Переподключить и применить правила",false,()->{
                if(WarpService.requested) startService(new Intent(this,WarpService.class).setAction(WarpService.APPLY_ROUTES));
                else routes();
            }),8);
            add(content,button("Проверить URL по правилам",false,this::checkSystemRoute),3);
        }
        add(content,button("Добавить правило",true,this::addRule),12);
        add(content,button("Списки Loyalsoldier",false,this::catalog),3);
        try {
            JSONArray rules=store.rules();
            for(int i=0;i<rules.length();i++) {
                int position=i;
                JSONObject rule=rules.getJSONObject(i);
                LinearLayout entry=card(content);
                String kind=rule.getString("kind");
                label(entry,("remote".equals(kind)?"":kind+": ")+rule.getString("value"));
                entry.addView(text(actionLabel(rule.getString("action")),14,GREEN));
                add(entry,button("Действие и приоритет",false,()->editRule(position)),6);
            }
        } catch(Exception error) { toast("Не удалось прочитать правила"); }
    }

    private void checkSystemRoute() {
        if(WarpService.access==null) { toast("Дождитесь подключения VPN"); return; }
        EditText input=field("URL HTTPS",prefs.getString("ping-url",Store.DEFAULT_PING),false);
        fieldDialog("Проверка системного маршрута",input,()->{
            String url=value(input);
            try { Store.checkURL(url); }
            catch(IOException error) { input.setError(error.getMessage()); return false; }
            if(!url.startsWith("https://")) { input.setError("Укажите URL HTTPS"); return false; }
            runSystemRouteCheck(url);
            return true;
        });
    }

    private void runSystemRouteCheck(String url) {
        WarpService.Access access=WarpService.access;
        if(access==null) { toast("Дождитесь подключения VPN"); return; }
        perform("Проверка системного маршрута…",()->{
            int status=tools.checkSystemRoute(url);
            if(WarpService.access!=access) throw new IOException("VPN изменился во время проверки");
            return status;
        },code->new AlertDialog.Builder(this).setTitle("Системный маршрут")
                .setMessage("HTTP "+code).setPositiveButton("Закрыть",null).show());
    }

    private void addRule() {
        String[] types={"Домен и поддомены","IP или CIDR","Набор правил из репозитория"};
        choice("Тип правила",types,-1,index->{
            if(index==2) { newRemoteRule(); return; }
            EditText input=field(index==0?"example.org":"203.0.113.0/24","",false);
            fieldDialog("Добавить правило",input,()->{
                String data=value(input).toLowerCase(java.util.Locale.ROOT);
                boolean valid=index==0?validDomain(data):validIp(data);
                if(!valid) { input.setError("Проверьте значение"); return false; }
                selectAction(index==0?"domain":"ip",data,-1);
                return true;
            });
        });
    }

    private void newRemoteRule() {
        LinearLayout form=dialogContent();
        EditText name=field("Название","",false);
        EditText url=field("HTTPS URL файла JSON или SRS","",true);
        form.addView(name);
        add(form,url,8);
        add(form,pasteButton(url),3);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Набор правил из репозитория").setView(form)
                .setNegativeButton("Отмена",null).setPositiveButton("Выбрать действие",null).create();
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view->{
            String title=value(name), address=value(url);
            if(title.isEmpty() || title.length()>80) { name.setError("Введите название (до 80 символов)"); return; }
            try { RemoteRules.url(address); }
            catch(IOException error) { url.setError(error.getMessage()); return; }
            dialog.dismiss();
            choice("Маршрут для "+title,new String[]{"Через VPN","Напрямую","Блокировать"},-1,index->
                    downloadRule(title,address,new String[]{"proxy","direct","block"}[index],null));
        });
    }

    private void downloadRule(String name,String url,String action,JSONObject original) {
        WarpService.Access access=WarpService.access;
        if(access==null && WarpService.requested) { toast("Дождитесь подключения VPN"); return; }
        perform("Загрузка набора правил…",()->{
            store.updateRemote(name,url,action,original,tools,access);
            return true;
        },result->routes());
    }

    private void catalog() {
        String[] options={"Домены geosite","Сети geoip","Обновить через VPN","Обновить по маршруту ОС","Обновить через WARP"};
        choice("Каталог Loyalsoldier",options,-1,index->{
            if(index<2) catalogLists(index==0?"geosite":"geoip");
            else {
                WarpService.Access access=WarpService.access;
                perform("Загрузка каталога…",()->{ store.updateCatalog(tools,access,index==3,index==4); return true; },result->toast("Каталог обновлён"));
            }
        });
    }

    private void catalogLists(String kind) {
        perform("Чтение каталога…",()->{
            store.ensureCatalog(tools);
            return store.list(kind);
        },names->{
            LinearLayout form=dialogContent();
            EditText search=field("Поиск по имени списка","",false);
            form.addView(search);
            ListView list=new ListView(this);
            form.addView(list,new LinearLayout.LayoutParams(-1,dp(340)));
            List<String> current=new ArrayList<>();
            android.widget.ArrayAdapter<String> rows=new android.widget.ArrayAdapter<>(this,
                    android.R.layout.simple_list_item_1,current);
            list.setAdapter(rows);
            Consumer<String> filter=query->{
                current.clear();
                String key=query.toLowerCase(java.util.Locale.ROOT);
                for(int i=0;i<names.length();i++) {
                    String name=names.optString(i);
                    if(name.contains(key)) current.add(name);
                }
                rows.notifyDataSetChanged();
            };
            filter.accept("");
            search.addTextChangedListener(watch(filter));
            AlertDialog dialog=new AlertDialog.Builder(this).setTitle(kind).setView(form).setNegativeButton("Назад",null).create();
            list.setOnItemClickListener((parent,v,position,id)->{
                String tag=current.get(position); dialog.dismiss(); selectAction(kind,tag,-1);
            });
            dialog.show();
        });
    }

    private void selectAction(String kind,String value,int position) {
        choice("Маршрут для "+value,new String[]{"Через VPN","Напрямую","Блокировать"},-1,index->{
            try {
                JSONArray list=store.rules();
                JSONObject rule=position<0?new JSONObject().put("kind",kind).put("value",value):list.getJSONObject(position);
                rule.put("action",new String[]{"proxy","direct","block"}[index]);
                if(position<0) list.put(rule);
                store.saveRules(list);
                routes();
            } catch(Exception error) { toast(safe(error)); }
        });
    }

    private void editRule(int position) {
        try {
            JSONArray rules=store.rules();
            JSONObject rule=rules.getJSONObject(position);
            String[] options="remote".equals(rule.getString("kind"))
                    ?new String[]{"Изменить действие","Выше","Ниже","Удалить","Обновить из репозитория"}
                    :new String[]{"Изменить действие","Выше","Ниже","Удалить"};
            choice("Правило",options,-1,index->{
                try {
                    JSONArray updated=store.rules();
                    if(index==0) selectAction(rule.getString("kind"),rule.getString("value"),position);
                    else if(index==3) { updated.remove(position); store.saveRules(updated); routes(); }
                    else if(index==4) downloadRule(rule.getString("value"),rule.getString("url"),rule.getString("action"),rule);
                    else {
                        int to=position+(index==1?-1:1);
                        if(to<0||to>=updated.length()) return;
                        Object item=updated.get(to); updated.put(to,updated.get(position)); updated.put(position,item);
                        store.saveRules(updated); routes();
                    }
                } catch(Exception error) { toast(safe(error)); }
            });
        } catch(Exception error) { toast(safe(error)); }
    }

    private void settings() {
        frame("Настройки",true);
        LinearLayout core=card(content);
        label(core,"Ядро VPS");
        add(core,button(labelCore(prefs.getString("engine",Config.AUTO)),false,()->setting("Ядро VPS","engine",
                new String[]{Config.AUTO,Config.XRAY,Config.SING},new String[]{"Авто","Xray","sing-box"})),4);
        label(core,"Транспорт WARP");
        add(core,button(transportLabel(),false,()->setting("Транспорт WARP","masque-transport",
                new String[]{"auto","awg","h2","h3"},new String[]{"Авто","AmneziaWG","MASQUE HTTP/2","MASQUE HTTP/3"})),4);

        LinearLayout profile=card(content);
        label(profile,"Профиль MASQUE");
        profile.addView(text(prefs.getString("masque","").isEmpty()?"Профиль отсутствует":"Профиль сохранён",14,MUTED));
        add(profile,button("Импортировать JSON",false,this::openProfile),6);
        add(profile,button("Регистрация Cloudflare",false,()->confirm("Создать устройство WARP?",
                "Будет создан новый профиль MASQUE. Продолжая, вы принимаете условия Cloudflare WARP.",()->{
                    if(WarpService.requested) { toast("Сначала отключите VPN"); return; }
                    perform("Регистрация MASQUE…",tools::register,data->{
                        prefs.edit().putString("masque",data).apply();
                        settings();
                    });
                })),3);
        if (prefs.getString(WarpRoutes.ACCOUNT, "").isEmpty()) {
            add(profile,text("Без профиля AmneziaWG режим «Авто» проверяет только MASQUE.",14,MUTED),4);
            add(profile,button("Регистрация AmneziaWG",false,()->confirm("Создать устройство AmneziaWG?",
                    "Cloudflare создаст отдельный профиль WARP. Продолжая, вы принимаете условия Cloudflare WARP.",()->{
                        if(WarpService.requested) { toast("Сначала отключите VPN"); return; }
                        perform("Регистрация AmneziaWG…",tools::registerAwg,data->{
                            prefs.edit().putString(WarpRoutes.ACCOUNT,data).apply();
                            settings();
                        });
                    })),3);
        } else {
            add(profile,text("Профиль AmneziaWG сохранён",14,MUTED),4);
        }
        String entryLabel = "выключен";
        String entry = prefs.getString(Store.ENTRY_SELECTION, "");
        if (!entry.isEmpty() || !prefs.getString(EntryProfile.PREFERENCE, "").isEmpty()) {
            try { entryLabel = new JSONObject(entry).getString("title"); }
            catch (org.json.JSONException error) { entryLabel = "выберите из подписки"; }
        }
        add(profile,button("Первичный сервер · " + entryLabel,false,this::entrySettings),3);

        LinearLayout network=card(content);
        label(network,"Подписки и диагностика");
        boolean warp="masque".equals(prefs.getString("subscription-route","auto"));
        add(network,button(warp?"Обновление: через WARP":"Обновление: через активный VPS",false,
                ()->setting("Маршрут обновления","subscription-route",new String[]{"auto","masque"},
                        new String[]{"Активное подключение","Напрямую через WARP"})),4);
        add(network,button("Адрес для пинга",false,()->{
            EditText input=field("HTTPS URL",prefs.getString("ping-url",Store.DEFAULT_PING),false);
            fieldDialog("Адрес проверки",input,()->{
                try { Store.checkURL(value(input)); prefs.edit().putString("ping-url",value(input)).apply(); return true; }
                catch(IOException error) { input.setError(error.getMessage()); return false; }
            });
        }),3);
        add(network,button("Диагностика подключения",false,()->new AlertDialog.Builder(this).setTitle("Диагностика")
                .setMessage(WarpService.status+"\nТранспорт: "+transportLabel()+"\nЯдро: "+labelCore(prefs.getString("engine",Config.AUTO)))
                .setPositiveButton("Пинг через прокси",(d,i)->pingActive()).setNegativeButton("Закрыть",null).show()),3);
    }

    private void setting(String title,String key,String[] values,String[] labels) {
        int selected=java.util.Arrays.asList(values).indexOf(prefs.getString(key,values[0]));
        choice(title,labels,Math.max(0,selected),index->{
            prefs.edit().putString(key,values[index]).apply();
            settings();
        });
    }

    private String transportLabel() {
        String value=prefs.getString("masque-transport","auto");
        switch (value) {
            case "h2": return "MASQUE HTTP/2";
            case "h3": return "MASQUE HTTP/3";
            case "awg": return "AmneziaWG";
            default: return "Авто";
        }
    }

    private void editVps() {
        EditText input=field("vless://… или hysteria2://…",prefs.getString("vps",""),true);
        fieldDialog("Ссылка VPS",input,()->{
            try {
                Store.parseNode(value(input));
                prefs.edit().putString("vps",value(input)).apply();
                connection();
                return true;
            } catch(Exception error) { input.setError("Проверьте ссылку VLESS или Hysteria2"); return false; }
        });
    }

    private void openProfile() {
        startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*")
                .addCategory(Intent.CATEGORY_OPENABLE),PROFILE_FILE);
    }

    private void entrySettings() {
        List<Store.Feed> feeds;
        try { feeds = store.feeds(); }
        catch (Exception error) { toast("Не удалось прочитать подписки"); return; }
        AlertDialog.Builder dialog = new AlertDialog.Builder(this).setTitle("Первичный сервер из подписки")
                .setNegativeButton("Отмена",null);
        if (feeds.isEmpty()) {
            dialog.setMessage("Подписки ещё не добавлены").setPositiveButton("Подписки", (d,i) -> show(1));
        } else {
            String[] names = feeds.stream().map(feed -> feed.name).toArray(String[]::new);
            dialog.setItems(names, (d,i) -> {
                Store.Feed feed=feeds.get(i);
                perform("Открытие сохранённой копии…",()->store.cached(feed),nodes->new FeedPage(feed,nodes,true).open());
            });
        }
        if (prefs.contains(Store.ENTRY_SELECTION) || prefs.contains(EntryProfile.PREFERENCE)) {
            dialog.setNeutralButton("Отключить", (d,i) -> {
                prefs.edit().remove(Store.ENTRY_SELECTION).remove(EntryProfile.PREFERENCE).apply();
                show(3);
            });
        }
        dialog.show();
    }

    private void saveEntry(Store.Feed feed, Store.Node node) {
        perform("Проверка профиля…", () -> {
            tools.checkEntry(EntryProfile.parse(node.uri));
            store.selectEntry(feed,node);
            return true;
        }, saved -> {
            show(3);
            if(WarpService.requested) toast("Первичный сервер выбран. Переподключитесь для применения");
        });
    }

    private void connect(boolean onlyWarp) {
        String transport = prefs.getString("masque-transport", "auto");
        boolean hasAwg = !prefs.getString(WarpRoutes.ACCOUNT, "").isEmpty();
        boolean needsMasque = !"awg".equals(transport) && !("auto".equals(transport) && hasAwg);
        if (needsMasque) {
            try { Config.masque(prefs.getString("masque","")); }
            catch(Exception error) { toast("Добавьте профиль MASQUE или зарегистрируйте AmneziaWG"); show(3); return; }
        } else if (!hasAwg) {
            toast("Сначала зарегистрируйте AmneziaWG"); show(3); return;
        }
        if(!onlyWarp) {
            try { Config.validate(prefs.getString("vps",""),prefs.getString("engine",Config.AUTO)); }
            catch(Exception error) { toast("Проверьте ссылку VPS и выбранное ядро"); return; }
        }
        permissionWarpOnly=onlyWarp;
        Intent permission=VpnService.prepare(this);
        if(permission==null) startVpn(onlyWarp);
        else startActivityForResult(permission,VPN_PERMISSION);
    }

    private void startVpn(boolean onlyWarp) {
        Intent intent=new Intent(this,WarpService.class);
        if(onlyWarp) intent.setAction(WarpService.WARP_ONLY);
        startForegroundService(intent);
    }
    private void stopVpn() { startService(new Intent(this,WarpService.class).setAction(WarpService.STOP)); }

    @Override protected void onActivityResult(int requestCode,int resultCode,Intent data) {
        super.onActivityResult(requestCode,resultCode,data);
        if(resultCode!=RESULT_OK) return;
        if(requestCode==VPN_PERMISSION) startVpn(permissionWarpOnly);
        else if(requestCode==PROFILE_FILE && data!=null && data.getData()!=null) {
            try(InputStream input=getContentResolver().openInputStream(data.getData())) {
                if(input==null) throw new IOException("profile");
                String profile=new String(Store.read(input,65536),StandardCharsets.UTF_8);
                Config.masque(profile);
                prefs.edit().putString("masque",profile).apply();
                show(3);
                toast("Профиль MASQUE сохранён");
            } catch(Exception error) { toast("Не удалось открыть JSON профиля MASQUE"); }
        }
    }

    @Override protected void onResume() { super.onResume(); handler.post(tick); }
    @Override protected void onPause() { handler.removeCallbacks(tick); super.onPause(); }
    @Override protected void onDestroy() {
        if(monitoredPage!=null) monitoredPage.cancel();
        worker.shutdownNow();
        super.onDestroy();
    }
    @Override public void onBackPressed() {
        if(feedPage!=null) show(feedPage.choosingEntry?3:1); else if(page!=0) show(0); else super.onBackPressed();
    }

    private <T> void perform(String message,Callable<T> action,Consumer<T> success) {
        if(busy>=2) { toast("Дождитесь завершения текущего запроса"); return; }
        int from=screen;
        screenError="";
        busy++;
        if(progress!=null) { progress.setText(message); progress.setTextColor(GREEN); progress.setVisibility(View.VISIBLE); }
        worker.execute(()->{
            try {
                T value=action.call();
                runOnUiThread(()->{
                    busy--; updateProgress();
                    if(!isFinishing()&&screen==from) success.accept(value);
                });
            } catch (Exception error) {
                runOnUiThread(()->{
                    busy--;
                    if(!isFinishing() && screen==from) screenError=safe(error);
                    updateProgress();
                });
            }
        });
    }

    private void updateProgress() {
        if(progress==null) return;
        progress.setVisibility(busy>0||!screenError.isEmpty()?View.VISIBLE:View.GONE);
        progress.setTextColor(busy==0&&!screenError.isEmpty()?0xFFFFB4AB:GREEN);
        if(busy==0 && !screenError.isEmpty()) progress.setText(screenError);
        else if(busy>0 && progress.getText().length()==0) progress.setText("Выполняется запрос…");
    }

    private static boolean validDomain(String data) {
        return data.length()<=253&&data.matches("[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+");
    }
    private static boolean validIp(String data) {
        String[] parts=data.split("/",-1);
        if(parts.length>2||!parts[0].matches("[0-9a-f:.]+")||(!parts[0].contains(":")&&!parts[0].matches("[0-9]+(?:\\.[0-9]+){3}"))) return false;
        try {
            java.net.InetAddress ip=java.net.InetAddress.getByName(parts[0]);
            int bits=parts.length==1?0:Integer.parseInt(parts[1]);
            return bits>=0&&bits<=ip.getAddress().length*8;
        } catch(Exception e) { return false; }
    }

    private static String labelCore(String value) { return Config.XRAY.equals(value)?"Xray":Config.SING.equals(value)?"sing-box":"Авто"; }
    private static String actionLabel(String value) { return "direct".equals(value)?"Напрямую":"block".equals(value)?"Блокировать":"Через VPN"; }
    private static String safe(Exception error) { return error instanceof IOException && error.getMessage()!=null && !error.getMessage().contains("://")
            ?error.getMessage():"Не удалось выполнить действие"; }

    private void choice(String title,String[] names,int selected,java.util.function.IntConsumer handler) {
        new AlertDialog.Builder(this).setTitle(title).setSingleChoiceItems(names,selected,(d,i)->{ d.dismiss(); handler.accept(i); })
                .setNegativeButton("Отмена",null).show();
    }
    private void confirm(String title,String detail,Runnable action) {
        new AlertDialog.Builder(this).setTitle(title).setMessage(detail).setNegativeButton("Отмена",null)
                .setPositiveButton("Продолжить",(dialog,which)->action.run()).show();
    }
    private void fieldDialog(String title,EditText input,java.util.function.BooleanSupplier save) {
        LinearLayout form=dialogContent(); form.addView(input);
        if(input.getTransformationMethod() instanceof PasswordTransformationMethod) add(form,pasteButton(input),3);
        AlertDialog d=new AlertDialog.Builder(this).setTitle(title).setView(form).setNegativeButton("Отмена",null)
                .setPositiveButton("Сохранить",null).create();
        d.show();
        d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{ if(save.getAsBoolean())d.dismiss(); });
    }

    private static TextWatcher watch(Consumer<String> change) {
        return new TextWatcher() {
            public void beforeTextChanged(CharSequence s,int start,int count,int after) {}
            public void onTextChanged(CharSequence s,int start,int before,int count) { change.accept(s.toString()); }
            public void afterTextChanged(Editable s) {}
        };
    }

    private LinearLayout column() { LinearLayout view=new LinearLayout(this); view.setOrientation(LinearLayout.VERTICAL); return view; }
    private Button pasteButton(EditText input) {
        return button("Вставить из буфера",false,()->{
            ClipboardManager clipboard=getSystemService(ClipboardManager.class);
            android.content.ClipData clip=clipboard.getPrimaryClip();
            CharSequence text=clip!=null&&clip.getItemCount()>0?clip.getItemAt(0).getText():null;
            if(text==null) { toast("В буфере обмена нет текста"); return; }
            input.setText(text);
            input.setSelection(input.length());
        });
    }
    private LinearLayout dialogContent() { LinearLayout form=column(); form.setPadding(dp(21),dp(5),dp(21),dp(9)); return form; }
    private LinearLayout card(LinearLayout parent) {
        LinearLayout view=column();
        view.setBackground(shape(CARD,16,EDGE));
        view.setPadding(dp(16),dp(15),dp(16),dp(13));
        add(parent,view,13);
        return view;
    }
    private void label(LinearLayout target,String title) {
        TextView label=text(title,16,TEXT); label.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        add(target,label,6);
    }
    private TextView text(String value,int size,int color) {
        TextView view=new TextView(this); view.setText(value); view.setTextSize(size); view.setTextColor(color); return view;
    }
    private Button button(String name,boolean primary,Runnable action) {
        Button b=new Button(this);
        b.setText(name); b.setAllCaps(false); b.setTextSize(15);
        b.setTextColor(primary?BASE:GREEN); b.setMinHeight(dp(46));
        b.setBackground(shape(primary?GREEN:EDGE,11,0));
        b.setPadding(dp(10),dp(5),dp(10),dp(5));
        b.setOnClickListener(v->action.run());
        return b;
    }
    private GradientDrawable shape(int color,int radius,int border) {
        GradientDrawable d=new GradientDrawable(); d.setColor(color); d.setCornerRadius(dp(radius));
        if(border!=0)d.setStroke(dp(1),border); return d;
    }
    private EditText field(String hint,String initial,boolean secret) {
        EditText field=new EditText(this);
        field.setTextSize(15); field.setTextColor(TEXT); field.setHintTextColor(MUTED);
        field.setInputType(InputType.TYPE_CLASS_TEXT|(secret?InputType.TYPE_TEXT_VARIATION_PASSWORD|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS:0));
        field.setSingleLine(true); field.setSelectAllOnFocus(false);
        if(secret)field.setTransformationMethod(PasswordTransformationMethod.getInstance());
        field.setHint(hint); field.setContentDescription(hint); field.setText(initial);
        return field;
    }
    private static String value(EditText input){ return input.getText().toString().trim(); }
    private void add(LinearLayout parent,View child,int top) {
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2); lp.topMargin=dp(top);
        parent.addView(child,lp);
    }
    private int dp(int value){ return Math.round(value*getResources().getDisplayMetrics().density); }
    private void toast(String text){ Toast.makeText(this,text,Toast.LENGTH_LONG).show(); }
}
