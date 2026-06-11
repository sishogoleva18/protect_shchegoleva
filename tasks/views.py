from django.shortcuts import render, redirect# render - для отображения HTML-шаблонов
# redirect - для перенаправления после действий
from django.http import JsonResponse # JsonResponse - для возврата JSON-данных в API
from django.views.decorators.csrf import csrf_exempt # csrf_exempt - для отключения CSRF-защиты
import random
import string
from datetime import datetime # datetime - для работы с датой и временем
import matplotlib
matplotlib.use('Agg') # Устанавливаем бэкенд для matplotlib
import matplotlib.pyplot as plt
import io
import base64 # base64 - для кодирования изображений в base64

request_log = []
pending_anomalies = []
admin_actions_log = []
blacklisted_ips = []  # Чёрный список IP
anomaly_threshold = 400  # Порог аномалии по умолчанию

def generate_api_key():
    return ''.join(random.choices(string.ascii_letters + string.digits, k=16))

def generate_random_ip():
    return f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}. {random.randint(1,255)}"# Генерация случайного IP-адреса

SOURCE_NAMES = {
    'legitimate': 'Легитимный',
    'suspicious': 'Подозрительный',
    'botnet': 'Ботнет',
    'spam': 'Спам'
}

OPERATION_NAMES = {
    'api_call': 'API-вызов',
    'send_sms': 'Отправка SMS',
    'auth': 'Аутентификация',
    'balance': 'Запрос баланса'
} # Словарь для преобразования типов источников и операций в читаемые названия

def get_source_name(source):
    return SOURCE_NAMES.get(source, source) # Функция для получения читаемого названия типа источника

def get_operation_name(operation):
    return OPERATION_NAMES.get(operation, operation)

def get_recommendations():
    recommendations = []

    if len(request_log) < 5:
        recommendations.append("📊 Накопите больше данных для получения рекомендаций")
        return recommendations# Если данных недостаточно, возвращаем сообщение

    total_anomalies = len([e for e in request_log if e.get('is_anomaly')])
    anomaly_percent = total_anomalies / len(request_log) * 100 if request_log else 0

    if anomaly_percent > 30:
        recommendations.append(f"⚠️ Высокий процент аномалий ({anomaly_percent:.1f}%). Рекомендуется ужесточить порог (сейчас {anomaly_threshold})")
    elif anomaly_percent > 15:
        recommendations.append(f"📈 Средний уровень аномалий ({anomaly_percent:.1f}%). Порог {anomaly_threshold} оптимален")

    spam_count = len([e for e in request_log if e.get('source_type') == 'Спам'])
    botnet_count = len([e for e in request_log if e.get('source_type') == 'Ботнет'])

    if spam_count > 20:
        recommendations.append(f"📨 Обнаружено много спам-запросов ({spam_count}). Добавьте IP в чёрный список")
    if botnet_count > 20:
        recommendations.append(f"🔥 Высокая активность ботнета ({botnet_count}). Временно повысьте вероятность блокировки до 90%")

    ip_anomalies = {} # Создаём словарь для подсчёта аномалий по IP
    for e in request_log:
        if e.get('is_anomaly'):
            ip = e.get('ip', 'unknown')
            ip_anomalies[ip] = ip_anomalies.get(ip, 0) + 1

    if ip_anomalies:
        top_ip = max(ip_anomalies, key=ip_anomalies.get)
        recommendations.append(f"🎯 Самый активный аномальный IP: {top_ip}. Добавьте его в чёрный список")

    blocked_count = len([e for e in request_log if e.get('status') == 'blocked'])
    if blocked_count > 0:
        block_rate = blocked_count / len(request_log) * 100
        recommendations.append(f"🛡️ Текущий уровень блокировки: {block_rate:.1f}%")

    return recommendations[:5]# Возвращаем первые 5 рекомендаций

def create_charts():
    charts = {}

    if len(request_log) < 3:# Если данных недостаточно, возвращаем пустой словарь
        return charts

    try:
        times = list(range(1, len(request_log[-30:]) + 1))
        counts = [e.get('requests_count', 0) for e in request_log[-30:]]#     Создаём график динамики запросов

        plt.figure(figsize=(10, 5))
        plt.plot(times, counts, marker='o', linewidth=2, color='#3b82f6', markersize=4)
        plt.title('Динамика запросов по времени', fontsize=12)
        plt.xlabel('Номер запроса')
        plt.ylabel('Количество запросов')
        plt.axhline(y=anomaly_threshold, color='red', linestyle='--', label=f'Порог аномалии ({anomaly_threshold})')
        plt.legend()
        plt.grid(True, alpha=0.3)#     Сохраняем график в буфер и кодируем в base64
        buf = io.BytesIO()
        plt.savefig(buf, format='png')
        buf.seek(0)
        charts['trend_chart'] = base64.b64encode(buf.getvalue()).decode()
        plt.close()

        source_stats = {}
        for e in request_log:
            src = e.get('source_type', 'unknown')
            source_stats[src] = source_stats.get(src, 0) + 1

        if source_stats:
            plt.figure(figsize=(8, 6))
            plt.pie(source_stats.values(), labels=source_stats.keys(), autopct='%1.1f%%', startangle=90)
            plt.title('Распределение типов источников')
            buf = io.BytesIO()
            plt.savefig(buf, format='png')
            buf.seek(0)
            charts['source_pie'] = base64.b64encode(buf.getvalue()).decode()#     Закрываем график
            plt.close()

        block_stats = {}
        for e in request_log:
            src = e.get('source_type', 'unknown')
            if src not in block_stats:
                block_stats[src] = {'total': 0, 'blocked': 0}
            block_stats[src]['total'] += 1
            if e.get('status') == 'blocked':
                block_stats[src]['blocked'] += 1

        if block_stats:
            sources = list(block_stats.keys())
            percents = [block_stats[s]['blocked'] / block_stats[s]['total'] * 100 for s in sources]
            plt.figure(figsize=(10, 5))
            plt.bar(sources, percents, color=['#3b82f6', '#f59e0b', '#ef4444', '#8b5cf6'])
            plt.title('Процент блокировки по типам источников')
            plt.xlabel('Тип источника')
            plt.ylabel('Блокировка (%)')
            plt.ylim(0, 105)
            for i, p in enumerate(percents):
                plt.text(i, p + 1, f'{p:.1f}%', ha='center')
            buf = io.BytesIO()
            plt.savefig(buf, format='png')
            buf.seek(0)
            charts['block_rate'] = base64.b64encode(buf.getvalue()).decode()
            plt.close()

        ip_anomalies = {}
        for e in request_log:
            if e.get('is_anomaly'):
                ip = e.get('ip', 'unknown')
                ip_anomalies[ip] = ip_anomalies.get(ip, 0) + 1

        if ip_anomalies:
            top_ips = dict(sorted(ip_anomalies.items(), key=lambda x: x[1], reverse=True)[:5])
            plt.figure(figsize=(10, 5))
            plt.barh(list(top_ips.keys()), list(top_ips.values()), color='#f59e0b')
            plt.title('Топ-5 IP с аномалиями')
            plt.xlabel('Количество аномалий')
            for i, (ip, count) in enumerate(top_ips.items()):
                plt.text(count + 0.5, i, str(count), va='center')
            buf = io.BytesIO()
            plt.savefig(buf, format='png')
            buf.seek(0)
            charts['top_ips'] = base64.b64encode(buf.getvalue()).decode()
            plt.close()

    except Exception as e:
        print(f"Chart error: {e}")

    return charts

@csrf_exempt
def traffic_monitor(request):
    global anomaly_threshold, blacklisted_ips

    stats = {
        'total': len(request_log),
        'blocked': len([x for x in request_log if x.get('status') == 'blocked']),
        'anomaly': len([x for x in request_log if x.get('is_anomaly') == True])
    }

    ip = generate_random_ip()

    # Проверка IP в чёрном списке
    if ip in blacklisted_ips:
        status = 'blocked'
        is_anomaly = True
        requests_count = random.randint(100, 600)
        message_extra = ' (IP в чёрном списке)'
    else:
        source_type = random.choice(['legitimate', 'suspicious', 'botnet', 'spam'])
        operation_type = random.choice(['api_call', 'send_sms', 'auth', 'balance'])
        api_key = generate_api_key()
        requests_count = random.randint(1, 600)
        is_anomaly = requests_count > anomaly_threshold

        block_probability = {
            'legitimate': 0,
            'suspicious': 25,
            'botnet': 85,
            'spam': 70
        }.get(source_type, 0)

        should_block = random.randint(1, 100) <= block_probability
        status = 'blocked' if should_block else 'passed'
        message_extra = ''
        operation_type_display = get_operation_name(operation_type)
        source_type_display = get_source_name(source_type)

    event = {
        'id': len(request_log) + 1,
        'timestamp': datetime.now().strftime('%H:%M:%S'),
        'ip': ip,
        'source_type': source_type_display if 'source_type_display' in locals() else 'Чёрный список',
        'operation_type': operation_type_display if 'operation_type_display' in locals() else 'Заблокирован',
        'requests_count': requests_count,
        'status': status,
        'is_anomaly': is_anomaly,
        'api_key': api_key if 'api_key' in locals() else 'BLACKLISTED',
        'admin_decision': None
    }

    request_log.append(event)

    if is_anomaly and not any(a.get('id') == event['id'] for a in pending_anomalies):
        pending_anomalies.append(event)

    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return JsonResponse({'status': 'ok'})

    return render(request, 'traffic_monitor.html', {'stats': stats, 'logs': request_log[-20:]})

@csrf_exempt
def set_threshold(request):
    global anomaly_threshold
    if request.method == 'POST':
        try:
            new_threshold = int(request.POST.get('threshold', 400))
            if 50 <= new_threshold <= 2000:
                anomaly_threshold = new_threshold
                admin_actions_log.insert(0, {
                    'timestamp': datetime.now().strftime('%H:%M:%S'),
                    'action': f'Изменён порог аномалии на {new_threshold}',
                    'details': f'Был изменён с {anomaly_threshold if "anomaly_threshold" in globals() else 400} на {new_threshold}'
                })
        except:
            pass
    return redirect('filter_admin')

@csrf_exempt
def add_blacklist(request):
    global blacklisted_ips
    if request.method == 'POST':
        ip = request.POST.get('blacklist_ip', '').strip()
        if ip and ip not in blacklisted_ips:
            blacklisted_ips.append(ip)
            admin_actions_log.insert(0, {
                'timestamp': datetime.now().strftime('%H:%M:%S'),
                'action': f'IP {ip} добавлен в чёрный список',
                'details': 'Этот IP будет блокироваться всегда'
            })
    return redirect('filter_admin')

@csrf_exempt
def remove_blacklist(request):
    global blacklisted_ips
    if request.method == 'POST':
        ip = request.POST.get('remove_ip', '').strip()
        if ip in blacklisted_ips:
            blacklisted_ips.remove(ip)
            admin_actions_log.insert(0, {
                'timestamp': datetime.now().strftime('%H:%M:%S'),
                'action': f'IP {ip} удалён из чёрного списка',
                'details': ''
            })
    return redirect('filter_admin')

def filter_admin(request):
    global pending_anomalies, request_log, admin_actions_log, anomaly_threshold, blacklisted_ips

    if request.method == 'GET' and 'decision' in request.GET:
        event_id = int(request.GET.get('event_id', -1))
        decision = request.GET.get('decision', '')

        for i, anomaly in enumerate(pending_anomalies):
            if anomaly.get('id') == event_id:
                pending_anomalies[i]['admin_decision'] = decision

                action_record = {
                    'timestamp': datetime.now().strftime('%H:%M:%S'),
                    'event_id': event_id,
                    'ip': anomaly.get('ip'),
                    'source_type': anomaly.get('source_type'),
                    'decision': decision,
                    'operation_type': anomaly.get('operation_type'),
                    'requests_count': anomaly.get('requests_count')
                }
                admin_actions_log.insert(0, action_record)

                for event in request_log:
                    if event.get('id') == event_id:
                        event['admin_decision'] = decision
                        if decision == 'block':
                            event['status'] = 'blocked'
                        elif decision == 'allow':
                            event['status'] = 'passed'
                        break
                break

        pending_anomalies = [a for a in pending_anomalies if a.get('admin_decision') is None]
        return redirect('filter_admin')

    charts = create_charts()
    anomalies_for_admin = [a for a in pending_anomalies if a.get('admin_decision') is None]
    recommendations = get_recommendations()

    return render(request, 'filter_admin.html', {
        'anomalies': anomalies_for_admin,
        'all_events': request_log[-50:],
        'charts': charts,
        'recommendations': recommendations,
        'admin_actions': admin_actions_log[:30],
        'anomaly_threshold': anomaly_threshold,
        'blacklisted_ips': blacklisted_ips
    })

def get_stats(request):
    logs_with_names = []
    for log in request_log[-20:]:
        log_copy = log.copy()
        logs_with_names.append(log_copy)

    stats = {
        'total': len(request_log),
        'blocked': len([x for x in request_log if x.get('status') == 'blocked']),
        'anomaly': len([x for x in request_log if x.get('is_anomaly') == True]),
        'logs': logs_with_names
    }
    return JsonResponse(stats, safe=False)